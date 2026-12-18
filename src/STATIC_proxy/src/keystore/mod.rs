use anyhow::{anyhow, Result};
use serde::Deserialize;
use std::fs;
use std::path::PathBuf;

#[cfg(not(target_os = "windows"))]
use keyring::{Entry, Error as KeyringError};

#[cfg(target_os = "windows")]
use std::ptr;
#[cfg(target_os = "windows")]
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::Cryptography::{CryptProtectData, CryptUnprotectData, CRYPT_INTEGER_BLOB},
};

/// Supported keystore backends.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum KeystoreMode {
    File,
    Keychain,
}

impl Default for KeystoreMode {
    fn default() -> Self {
        KeystoreMode::Keychain
    }
}

/// Configuration for secure keystore usage.
#[derive(Debug, Clone, Deserialize)]
pub struct KeystoreConfig {
    #[serde(default)]
    pub mode: KeystoreMode,
    /// Service name used by OS keychains.
    #[serde(default = "default_service")]
    pub service: String,
    /// Account/item name used by OS keychains.
    #[serde(default = "default_account")]
    pub account: String,
}

impl Default for KeystoreConfig {
    fn default() -> Self {
        Self {
            mode: KeystoreMode::Keychain,
            service: default_service(),
            account: default_account(),
        }
    }
}

fn default_service() -> String {
    "404.static_proxy".to_string()
}

fn default_account() -> String {
    "ca_key".to_string()
}

pub trait KeyStore: Send + Sync {
    fn get_secret(&self, key: &str) -> Result<Option<Vec<u8>>>;
    fn set_secret(&self, key: &str, value: &[u8]) -> Result<()>;
}

/// Factory to build a keystore from config.
pub fn build_keystore(cfg: &KeystoreConfig, protected_storage_path: PathBuf) -> Box<dyn KeyStore> {
    match cfg.mode {
        KeystoreMode::File => Box::new(FileKeyStore::new(protected_storage_path)),
        KeystoreMode::Keychain => {
            #[cfg(target_os = "windows")]
            {
                Box::new(WindowsDpapiKeyStore::new(protected_storage_path))
            }

            #[cfg(not(target_os = "windows"))]
            {
                Box::new(KeychainKeyStore {
                    service: cfg.service.clone(),
                    account: cfg.account.clone(),
                })
            }
        }
    }
}

struct FileKeyStore {
    path: PathBuf,
}

impl FileKeyStore {
    fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

/// Use an opened handle for all checks. Never follow a link to a key or read a device.
pub(crate) fn read_material(path: &std::path::Path, private: bool) -> Result<Option<Vec<u8>>> {
    use std::io::Read;
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let meta = file.metadata()?;
    anyhow::ensure!(meta.is_file(), "expected regular CA material");
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid reads the process credential and takes no pointers.
        anyhow::ensure!(
            meta.nlink() == 1 && meta.uid() == unsafe { libc::geteuid() },
            "foreign or multiply linked CA material"
        );
        anyhow::ensure!(
            meta.mode() & (if private { 0o077 } else { 0o022 }) == 0,
            "unsafe CA permissions. Verify ownership and restrict the file to mode 0600"
        );
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        anyhow::ensure!(
            meta.file_attributes()
                & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT
                == 0,
            "linked CA material"
        );
        if private {
            crate::control::token_acl::check(&file)?;
        }
    }
    let mut bytes = Vec::new();
    file.take(65537).read_to_end(&mut bytes)?;
    anyhow::ensure!(
        !bytes.is_empty() && bytes.len() <= 65536,
        "empty or oversized CA material"
    );
    Ok(Some(bytes))
}

pub(crate) fn write_material(path: &std::path::Path, value: &[u8]) -> Result<()> {
    use std::io::Write;
    let parent = path.parent().ok_or_else(|| anyhow!("missing CA parent"))?;
    fs::create_dir_all(parent)?;
    let temp = parent.join(format!(".new-{}", uuid::Uuid::new_v4()));
    #[cfg(windows)]
    let mut file = crate::control::token_acl::create(&temp)?;
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&temp)?
    };
    let result = (|| -> Result<()> {
        file.write_all(value)?;
        file.sync_all()?;
        drop(file);
        fs::hard_link(&temp, path)?;
        Ok(())
    })();
    fs::remove_file(&temp)?;
    #[cfg(unix)]
    fs::File::open(parent)?.sync_all()?;
    result
}

impl KeyStore for FileKeyStore {
    fn get_secret(&self, _key: &str) -> Result<Option<Vec<u8>>> {
        read_material(&self.path, true)
    }
    fn set_secret(&self, _key: &str, value: &[u8]) -> Result<()> {
        write_material(&self.path, value)
    }
}

#[cfg(not(target_os = "windows"))]
struct KeychainKeyStore {
    service: String,
    account: String,
}

#[cfg(not(target_os = "windows"))]
impl KeyStore for KeychainKeyStore {
    fn get_secret(&self, key: &str) -> Result<Option<Vec<u8>>> {
        anyhow::ensure!(
            cfg!(target_os = "macos"),
            "no native keychain backend here. Configure file keystore explicitly"
        );
        let entry = Entry::new(&self.service, &format!("{}/{}", self.account, key))
            .map_err(|e| anyhow!("keychain entry failed: {e}"))?;
        match entry.get_password() {
            Ok(value) => {
                if value.trim().is_empty() {
                    return Err(anyhow!("empty keychain value"));
                }
                Ok(Some(value.into_bytes()))
            }
            Err(KeyringError::NoEntry) => Ok(None),
            Err(e) => Err(anyhow!("keychain get failed: {e}")),
        }
    }

    fn set_secret(&self, key: &str, value: &[u8]) -> Result<()> {
        let entry = Entry::new(&self.service, &format!("{}/{}", self.account, key))
            .map_err(|e| anyhow!("keychain entry failed: {e}"))?;
        let value = std::str::from_utf8(value)
            .map_err(|_| anyhow!("keychain only supports UTF-8 secrets"))?;
        entry
            .set_password(value)
            .map_err(|e| anyhow!("keychain set failed: {e}"))?;

        Ok(())
    }
}

#[cfg(target_os = "windows")]
struct WindowsDpapiKeyStore {
    path: PathBuf,
}

#[cfg(target_os = "windows")]
impl WindowsDpapiKeyStore {
    fn new(path: PathBuf) -> Self {
        Self { path }
    }
}

#[cfg(target_os = "windows")]
impl KeyStore for WindowsDpapiKeyStore {
    fn get_secret(&self, _key: &str) -> Result<Option<Vec<u8>>> {
        read_material(&self.path, false)?
            .map(|enc| dpapi_unprotect(&enc))
            .transpose()
    }
    fn set_secret(&self, _key: &str, value: &[u8]) -> Result<()> {
        write_material(&self.path, &dpapi_protect(value)?)
    }
}

#[cfg(target_os = "windows")]
fn dpapi_protect(data: &[u8]) -> Result<Vec<u8>> {
    let mut in_blob = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };

    let ok = unsafe {
        CryptProtectData(
            &mut in_blob,
            ptr::null(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null_mut(),
            windows_sys::Win32::Security::Cryptography::CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };

    if ok == 0 {
        return Err(anyhow!("CryptProtectData failed"));
    }

    let out = unsafe {
        let slice = std::slice::from_raw_parts_mut(out_blob.pbData, out_blob.cbData as usize);
        let vec = slice.to_vec();
        zeroize::Zeroize::zeroize(slice);
        LocalFree(out_blob.pbData.cast());
        vec
    };

    Ok(out)
}

#[cfg(target_os = "windows")]
fn dpapi_unprotect(data: &[u8]) -> Result<Vec<u8>> {
    if data.is_empty() {
        return Err(anyhow!("empty blob"));
    }

    let mut in_blob = CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };

    let ok = unsafe {
        CryptUnprotectData(
            &mut in_blob,
            ptr::null_mut(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null_mut(),
            windows_sys::Win32::Security::Cryptography::CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };

    if ok == 0 {
        return Err(anyhow!("CryptUnprotectData failed"));
    }

    let out = unsafe {
        let slice = std::slice::from_raw_parts_mut(out_blob.pbData, out_blob.cbData as usize);
        let vec = slice.to_vec();
        zeroize::Zeroize::zeroize(slice);
        LocalFree(out_blob.pbData.cast());
        vec
    };

    Ok(out)
}
