/* The generator and manager share one serialization of effective settings.
 * Version 5 hashes the derivation mode with the settings. The slice hash
 * records the source file separately so spelling changes do not change
 * the digest. Origin binding requires an independently supplied slice pin.
 */
#pragma once

#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

struct rose_canon_fields {
	uint32_t profile_id;
	uint32_t revision;
	uint64_t epoch;
	uint32_t ttl_v4;		/* 0 when the profile carries no TTL */
	uint32_t hop_limit_v6;	/* 0 likewise */
	uint32_t window;	/* 0 when no window is carried */
	uint32_t mss_v4;	/* 0 when no template is carried */
	uint32_t mss_v6;	/* 0 likewise */
	uint32_t wscale;	/* 0 likewise */
	char options[256];	/* comma-joined option names, "" if none */
	char derivation_mode[32]; /* as printed: meta.derivation_mode; a digest input */
	char slice_sha256[65];	/* as printed: meta.slice_sha256; provenance only, NOT digested (v5) */
	int df_ipid_zero;	/* 0 = keep, 1 = df_set_ipid_zero */
	int ts_offset_policy;	/* 0 = keep, 1 = offset */
	int32_t ts_offset;	/* printed only under the offset policy */
	long st_timestamps;
	long st_window_scaling;
	long st_sack;
	long st_ecn;		/* RESOLVED: 1 for any nonzero intent */
	long st_default_ttl;	/* RESOLVED: explicit, else ttl_v4, else 64 */
	long st_rwnd_init;	/* RESOLVED bytes: explicit, else window */
	long st_window_clamp;
	long st_advmss_v4;
	long st_advmss_v6;
};

/* Serialize the canonical form. Returns the snprintf result
 * (the full length the form needs); callers size buffers so it
 * never truncates (2048 bytes is ample for every field bound the
 * generator's range checks admit). */
static inline int
rose_canonical_serialize(const struct rose_canon_fields *f,
			 char *buf, size_t len)
{
	return snprintf(buf, len,
		 "rose-profile-v5\n"
		 "profile_id=%u\n"
		 "revision=%u\n"
		 "epoch=%llu\n"
		 "ttl_v4=%u\n"
		 "hop_limit_v6=%u\n"
		 "window=%u\n"
		 "mss_v4=%u\n"
		 "mss_v6=%u\n"
		 "wscale=%u\n"
		 "options=%s\n"
		 "df_ipid=%s\n"
		 "ts_policy=%s\n"
		 "ts_offset=%d\n"
		 "stack.timestamps=%ld\n"
		 "stack.window_scaling=%ld\n"
		 "stack.sack=%ld\n"
		 "stack.ecn=%ld\n"
		 "stack.default_ttl=%ld\n"
		 "stack.rwnd_init=%ld\n"
		 "stack.window_clamp=%ld\n"
		 "stack.route_advmss_v4=%ld\n"
		 "stack.route_advmss_v6=%ld\n"
		 "derivation_mode=%s\n",
		 f->profile_id, f->revision,
		 (unsigned long long)f->epoch,
		 f->ttl_v4, f->hop_limit_v6, f->window,
		 f->mss_v4, f->mss_v6, f->wscale,
		 f->options,
		 f->df_ipid_zero ? "df_set_ipid_zero" : "keep",
		 f->ts_offset_policy ? "offset" : "keep",
		 f->ts_offset_policy ? f->ts_offset : 0,
		 f->st_timestamps, f->st_window_scaling, f->st_sack,
		 f->st_ecn, f->st_default_ttl, f->st_rwnd_init,
		 f->st_window_clamp, f->st_advmss_v4, f->st_advmss_v6,
		 f->derivation_mode);
}

/* The applied settings set: every value rose_cohere writes to
 * the stack, derived from the authenticated canonical fields and
 * from nothing else. The sysctl/sockops/route lines printed in a
 * settings file are claims about this derivation; verifiers
 * compare them against it and appliers apply THIS, so an edited
 * line cannot reach the stack. */
struct rose_applied {
	long tcp_timestamps;
	long tcp_window_scaling;
	long tcp_sack;
	long tcp_ecn;
	long ip_default_ttl;
	long rwnd_init_packets;
	long window_clamp;
	long needs_ecn;
	long advmss_v4;
	long advmss_v6;
};

static inline void
rose_derive_applied(const struct rose_canon_fields *f,
		    struct rose_applied *a)
{
	long packets;

	a->tcp_timestamps = f->st_timestamps;
	a->tcp_window_scaling = f->st_window_scaling;
	a->tcp_sack = f->st_sack;
	/* The canonical ecn is already resolved to request-or-not,
	 * which is exactly the sysctl value (in the current kernel
	 * enum, 1 requests ECN on outgoing connections; 2 would
	 * silently not) and the sockops needs_ecn flag. */
	a->tcp_ecn = f->st_ecn;
	a->ip_default_ttl = f->st_default_ttl;
	/* BPF_SOCK_OPS_RWND_INIT speaks in packets (MSS units), not
	 * bytes; the conversion happens here, where the MSS is
	 * known, so the applier never guesses. A zero packet count
	 * (no rwnd opinion, or no MSS to convert with) falls back
	 * to the window value, matching the generator's historical
	 * emission exactly. */
	packets = (f->st_rwnd_init && f->mss_v4)
		? (f->st_rwnd_init + (long)f->mss_v4 - 1) / (long)f->mss_v4
		: 0;
	a->rwnd_init_packets = packets ? packets : (long)f->window;
	a->window_clamp = f->st_window_clamp;
	a->needs_ecn = f->st_ecn;
	a->advmss_v4 = f->st_advmss_v4;
	a->advmss_v6 = f->st_advmss_v6;
}

/* ------------------------------------------------------------------ */
/* THE settings parser, shared. The manager and the generator    */
/* each carried a private copy of this parser and the copies had      */
/* drifted (the generator's stripped leading carriage returns, the    */
/* manager's stripped nothing): the same CRLF settings file parsed    */
/* differently in the two verifiers of the same digest. One parser,   */
/* here: lines split on \n, leading \r stripped (the generator's      */
/* behaviour), trailing \r stripped from values (so CRLF files parse  */
/* identically everywhere), '#' comments and blank lines skipped,     */
/* first '=' splits key from value, at most max pairs kept.           */
/* ------------------------------------------------------------------ */

struct set_kv { char key[96]; char val[320]; };

static inline const char *set_get(const struct set_kv *kvs, int n,
				  const char *key)
{
	int i;

	for (i = 0; i < n; i++)
		if (strcmp(kvs[i].key, key) == 0)
			return kvs[i].val;
	return NULL;
}

static inline int set_long(const struct set_kv *kvs, int n,
			   const char *key, long *out)
{
	const char *v = set_get(kvs, n, key);
	char *end;

	if (!v)
		return -1;
	*out = strtol(v, &end, 10);
	return (end && *end == '\0') ? 0 : -1;
}

static inline int set_ull(const struct set_kv *kvs, int n,
			  const char *key, unsigned long long *out)
{
	const char *v = set_get(kvs, n, key);
	char *end;

	if (!v)
		return -1;
	*out = strtoull(v, &end, 10);
	return (end && *end == '\0') ? 0 : -1;
}

static inline int rose_parse_settings_buf(char *buf, struct set_kv *kvs,
					  int max)
{
	int n = 0;
	char *save = NULL, *line;

	for (line = strtok_r(buf, "\n", &save); line;
	     line = strtok_r(NULL, "\n", &save)) {
		char *eq;
		size_t vl;

		while (*line == '\r')
			line++;
		if (!*line || *line == '#')
			continue;
		eq = strchr(line, '=');
		if (!eq || n >= max)
			continue;
		snprintf(kvs[n].key, sizeof(kvs[n].key), "%.*s",
			 (int)(eq - line), line);
		snprintf(kvs[n].val, sizeof(kvs[n].val), "%s", eq + 1);
		vl = strlen(kvs[n].val);
		while (vl && kvs[n].val[vl - 1] == '\r')
			kvs[n].val[--vl] = '\0';
		n++;
	}
	return n;
}

static inline int rose_parse_settings_file(const char *path,
					   struct set_kv *kvs, int max)
{
	static char buf[65536];
	FILE *f;
	size_t len;

	f = fopen(path, "rb");
	if (!f)
		return -1;
	len = fread(buf, 1, sizeof(buf) - 1, f);
	if (ferror(f) || !feof(f)) {
		fclose(f);
		return -1;
	}
	fclose(f);
	buf[len] = '\0';
	return rose_parse_settings_buf(buf, kvs, max);
}