/* STATIC Proxy (AGPL-3.0)

Copyright (C) 2025 - 404 Contributors

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with this program.  If not, see <https://www.gnu.org/licenses/>.

*/

use super::*;
use http_body::{Body, Frame};
use hyper_util::rt::TokioIo;
use std::{
    io,
    task::{ready, Context as TaskContext, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    time::timeout,
};

enum WireBody {
    Http1(hyper::body::Incoming),
    Http2(http2::RecvStream),
}

pub struct WireResponse(http::Response<WireBody>);
impl std::fmt::Debug for WireResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireResponse")
            .field("status", &self.status())
            .finish()
    }
}
impl WireResponse {
    pub fn headers(&self) -> &http::HeaderMap {
        self.0.headers()
    }
    pub fn status(&self) -> http::StatusCode {
        self.0.status()
    }
    pub fn version(&self) -> http::Version {
        self.0.version()
    }
    pub fn content_length(&self) -> Option<u64> {
        self.headers()
            .get(CONTENT_LENGTH)?
            .to_str()
            .ok()?
            .parse()
            .ok()
    }
    pub async fn upgrade(mut self) -> Result<TokioIo<hyper::upgrade::Upgraded>> {
        Ok(TokioIo::new(hyper::upgrade::on(&mut self.0).await?))
    }
}
impl Body for WireResponse {
    type Data = Bytes;
    type Error = io::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        let stream = match self.0.body_mut() {
            WireBody::Http1(body) => {
                return Pin::new(body).poll_frame(cx).map_err(io::Error::other)
            }
            WireBody::Http2(stream) => stream,
        };
        if let Some(data) = ready!(stream.poll_data(cx)) {
            let bytes = data.map_err(io::Error::other)?;
            stream
                .flow_control()
                .release_capacity(bytes.len())
                .map_err(io::Error::other)?;
            return Poll::Ready(Some(Ok(Frame::data(bytes))));
        }
        Poll::Ready(
            ready!(stream.poll_trailers(cx))
                .map_err(io::Error::other)?
                .map(|h| Ok(Frame::trailers(h))),
        )
    }
}

type Sender = http2::client::SendRequest<Bytes>;
type PoolKey = (TransportClientKey, String, u16);
pub struct DirectOriginFetcher {
    pub(super) max_response_body_bytes: usize,
    pool: parking_lot::Mutex<lru::LruCache<PoolKey, Sender>>,
}
impl DirectOriginFetcher {
    pub fn new(max_response_body_bytes: usize) -> Self {
        Self {
            max_response_body_bytes,
            pool: parking_lot::Mutex::new(lru::LruCache::new(
                std::num::NonZeroUsize::new(128).unwrap(),
            )),
        }
    }
}
async fn http1(
    io: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    request: &RequestParts,
    target: &OriginTarget,
    mut headers: http::HeaderMap,
) -> Result<WireResponse> {
    let uri: http::Uri = origin_url(request, target).parse()?;
    headers.insert(
        HOST,
        HeaderValue::from_str(uri.authority().context("origin authority")?.as_str())?,
    );
    let mut req = http::Request::builder()
        .method(request.method.clone())
        .uri(uri.path_and_query().context("missing path")?.clone())
        .body(http_body_util::Full::new(Bytes::copy_from_slice(
            request.body.as_bytes(),
        )))?;
    *req.headers_mut() = headers;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await?;
    tokio::spawn(async move {
        if let Err(e) = connection.with_upgrades().await {
            tracing::debug!(%e,"origin HTTP/1 connection closed");
        }
    });
    Ok(WireResponse(
        sender.send_request(req).await?.map(WireBody::Http1),
    ))
}

async fn http2_request(
    mut sender: Sender,
    request: &RequestParts,
    target: &OriginTarget,
) -> Result<WireResponse> {
    let mut req = http::Request::builder()
        .method(request.method.clone())
        .version(http::Version::HTTP_2)
        .uri(origin_url(request, target))
        .body(())?;
    *req.headers_mut() = upstream_headers(
        request,
        &target.host,
        target.port,
        UpstreamMode::PreferHttp2,
    );
    let mut body = request.body.as_bytes();
    let (mut response, mut upload) = sender.send_request(req, body.is_empty())?;
    while !body.is_empty() {
        upload.reserve_capacity(body.len().min(16384));
        let capacity = tokio::select! {
            biased;
            result=&mut response=>return Ok(WireResponse(result?.map(WireBody::Http2))),
            capacity=poll_fn(|cx|upload.poll_capacity(cx))=>capacity.context("origin closed request stream")??,
        };
        let (data, rest) = body.split_at(capacity.min(body.len()));
        upload.send_data(Bytes::copy_from_slice(data), rest.is_empty())?;
        body = rest;
    }
    Ok(WireResponse(response.await?.map(WireBody::Http2)))
}

pub(super) async fn send_request(
    fetcher: &DirectOriginFetcher,
    flow: &Flow,
    target: &OriginTarget,
    plan: Option<&TlsClientPlan>,
    mode: UpstreamMode,
) -> Result<WireResponse> {
    timeout(
        Duration::from_secs(90),
        exchange(fetcher, flow, target, plan, mode),
    )
    .await
    .context("upstream response header timeout")?
}

fn hostname(target: &OriginTarget) -> &str {
    target
        .host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&target.host)
}
async fn exchange(
    fetcher: &DirectOriginFetcher,
    flow: &Flow,
    target: &OriginTarget,
    plan: Option<&TlsClientPlan>,
    mode: UpstreamMode,
) -> Result<WireResponse> {
    let req = &flow.request;
    let key = (
        TransportClientKey::new(req, plan, mode, flow.metadata.transport_id),
        target.host.clone(),
        target.port,
    );
    if key.0.is_https && mode == UpstreamMode::PreferHttp2 {
        let cached = { fetcher.pool.lock().get(&key).cloned() };
        if let Some(sender) = cached {
            // A closed connection can be replaced only before handing it a request.
            if let Ok(sender) = sender.ready().await {
                return http2_request(sender, req, target).await;
            }
            fetcher.pool.lock().pop(&key);
        }
    }
    let tcp = timeout(
        Duration::from_secs(12),
        TcpStream::connect((hostname(target), target.port)),
    )
    .await
    .context("origin connect timeout")??;
    tcp.set_nodelay(true)?;
    let headers = || upstream_headers(req, &target.host, target.port, UpstreamMode::Http1Only);
    if !key.0.is_https {
        return http1(tcp, req, target, headers()).await;
    }
    let tls = connect_tls(tcp, target, plan, mode).await?;
    match tls.ssl().selected_alpn_protocol() {
        Some(b"h2") => {
            let builder = plan
                .and_then(|p| p.http2())
                .map(build_http2_config)
                .transpose()?
                .unwrap_or_else(http2::client::Builder::new);
            let (sender, connection) = builder.handshake::<_, Bytes>(tls).await?;
            tokio::spawn(async move {
                if let Err(e) = connection.await {
                    tracing::debug!(%e,"origin HTTP/2 connection closed");
                }
            });
            let sender = sender.ready().await?;
            fetcher.pool.lock().put(key, sender.clone());
            http2_request(sender, req, target).await
        }
        Some(b"http/1.1") | None => {
            anyhow::ensure!(
                plan.is_none_or(|p| select_alpn(p, mode).contains(&AlpnProtocol::HTTP1)),
                "required h2 was not negotiated"
            );
            http1(tls, req, target, headers()).await
        }
        _ => anyhow::bail!("unexpected ALPN from origin"),
    }
}
async fn connect_tls(
    tcp: TcpStream,
    target: &OriginTarget,
    plan: Option<&TlsClientPlan>,
    mode: UpstreamMode,
) -> Result<tokio_btls::SslStream<TcpStream>> {
    let ssl = origin_ssl(hostname(target), plan, mode, trust_store()?)?;
    let mut stream = tokio_btls::SslStream::new(ssl, tcp)?;
    timeout(Duration::from_secs(15), Pin::new(&mut stream).connect())
        .await
        .context("origin TLS timeout")?
        .context("verified origin TLS handshake failed")?;
    Ok(stream)
}
pub(super) async fn upgrade_request(
    request: &RequestParts,
    target: &OriginTarget,
    plan: Option<&TlsClientPlan>,
    headers: http::HeaderMap,
) -> Result<WireResponse> {
    timeout(Duration::from_secs(30), async {
        let tcp = TcpStream::connect((hostname(target), target.port)).await?;
        let stream = connect_tls(tcp, target, plan, UpstreamMode::Http1Only).await?;
        http1(stream, request, target, headers).await
    })
    .await
    .context("WebSocket handshake timeout")?
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt};
    #[tokio::test]
    async fn web_socket_upgrade_keeps_coalesced_first_frame() {
        let (client, mut server) = duplex(16384);
        let peer = tokio::spawn(async move {
            let mut request = [0; 4096];
            let n = server.read(&mut request).await.unwrap();
            assert!(request[..n].starts_with(b"GET /chat HTTP/1.1"));
            server.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n\x81\x02ok").await.unwrap();
        });
        let req = RequestParts {
            uri: "https://origin.test/chat".parse().unwrap(),
            ..Default::default()
        };
        let mut headers = http::HeaderMap::new();
        headers.insert("connection", HeaderValue::from_static("Upgrade"));
        headers.insert("upgrade", HeaderValue::from_static("websocket"));
        let response = http1(
            client,
            &req,
            &OriginTarget::new("origin.test".into(), 443),
            headers,
        )
        .await
        .unwrap();
        let mut upgraded = response.upgrade().await.unwrap();
        let mut bytes = [0; 4];
        upgraded.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"\x81\x02ok");
        peer.await.unwrap();
    }

    #[tokio::test]
    async fn http2_backpressure_and_authority() {
        let (client, server) = duplex(4096);
        let peer = tokio::spawn(async move {
            let mut conn = h2::server::handshake(server).await.unwrap();
            let (request, mut reply) = conn.accept().await.unwrap().unwrap();
            assert_eq!(request.uri().authority().unwrap(), "origin.test:8443");
            assert!(!request.headers().contains_key("x-hop"));
            let mut stream = reply.send_response(http::Response::new(()), false).unwrap();
            stream
                .send_data(Bytes::from(vec![42; 131072]), true)
                .unwrap();
            while conn.accept().await.is_some() {}
        });
        let (sender, conn) = http2::client::handshake(client).await.unwrap();
        let driver = tokio::spawn(conn);
        let mut request = RequestParts::default();
        request
            .headers
            .insert("connection", HeaderValue::from_static("x-hop"));
        request
            .headers
            .insert("x-hop", HeaderValue::from_static("only-local"));
        let response = http2_request(
            sender.ready().await.unwrap(),
            &request,
            &OriginTarget::new("origin.test".into(), 8443),
        )
        .await
        .unwrap();
        let parts = timeout(
            Duration::from_secs(5),
            response_into_parts(response, 131072),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(parts.body.as_bytes(), vec![42; 131072]);
        driver.abort();
        peer.abort();
    }
}
