//! Protected, process-serialized host storage for the MRML-owned OAuth client.
use crate::{Error, Result};
use std::{
    fs::{self, File, OpenOptions},
    path::{Path, PathBuf},
};

pub(super) trait Store {
    fn read(&self, key: &str) -> Result<Option<String>>;
    fn save(&self, key: &str, record: &str) -> Result<()>;
}
pub(super) const LIMIT: usize = 160 * 1024;
pub(super) struct Vault {
    #[cfg(windows)]
    directory: PathBuf,
    _lock: File,
}
impl Vault {
    pub fn open() -> Result<Self> {
        let dir = platform::directory()?;
        let handle = acquire_lock(&dir)?;
        Ok(Self {
            #[cfg(windows)]
            directory: dir,
            _lock: handle,
        })
    }
}
pub(super) fn acquire_lock(dir: &Path) -> Result<File> {
    let lockfile = dir.join("session.lock");
    match fs::symlink_metadata(&lockfile) {
        Ok(metadata) => {
            if !metadata.is_file() {
                return Err(Error::Storage);
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt as _;
                if metadata.file_attributes() & 0x400 != 0 {
                    return Err(Error::Storage);
                }
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(Error::Storage),
    }
    let handle = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lockfile)
        .map_err(|_| Error::Storage)?;
    handle.lock().map_err(|_| Error::Active)?;
    Ok(handle)
}
pub(super) fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 48
        && key
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}
#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use mrml_linux::DynamicLibrary;
    use std::{
        ffi::{CStr, CString, c_char, c_void},
        os::unix::fs::{DirBuilderExt, MetadataExt},
        ptr,
    };
    type Raw = *mut c_void;
    type SchemaNew = unsafe extern "C" fn(*const c_char, i32, ...) -> Raw;
    type DropSchema = unsafe extern "C" fn(Raw);
    type Lookup = unsafe extern "C" fn(Raw, Raw, *mut Raw, ...) -> *mut c_char;
    type Save = unsafe extern "C" fn(
        Raw,
        *const c_char,
        *const c_char,
        *const c_char,
        Raw,
        *mut Raw,
        ...
    ) -> i32;
    type FreePassword = unsafe extern "C" fn(*mut c_char);
    type FreeError = unsafe extern "C" fn(Raw);

    struct SecretApi {
        schema: SchemaNew,
        drop_schema: DropSchema,
        lookup: Lookup,
        save: Save,
        free_password: FreePassword,
        free_error: FreeError,
        _library: DynamicLibrary,
    }

    impl SecretApi {
        fn open() -> Result<Self> {
            let library = DynamicLibrary::open(c"libsecret-1.so.0").ok_or(Error::Storage)?;
            macro_rules! function {
                ($symbol:literal, $ty:ty) => {{
                    let symbol = library.symbol($symbol).ok_or(Error::Storage)?;
                    // SAFETY: these fixed names use the documented libsecret or linked GLib
                    // ABI, and the handle stays open while its typed symbols are in use.
                    unsafe { std::mem::transmute::<*mut c_void, $ty>(symbol) }
                }};
            }
            Ok(Self {
                schema: function!(c"secret_schema_new", SchemaNew),
                drop_schema: function!(c"secret_schema_unref", DropSchema),
                lookup: function!(c"secret_password_lookup_nonpageable_sync", Lookup),
                save: function!(c"secret_password_store_sync", Save),
                free_password: function!(c"secret_password_free", FreePassword),
                free_error: function!(c"g_error_free", FreeError),
                _library: library,
            })
        }
    }
    pub fn directory() -> Result<PathBuf> {
        let uid = mrml_linux::effective_user_id()
            .filter(|uid| *uid != 0)
            .ok_or(Error::Storage)?;
        let parent = PathBuf::from(format!("/run/user/{uid}"));
        let check = |path: &Path| -> Result<()> {
            let m = fs::symlink_metadata(path).map_err(|_| Error::Storage)?;
            if !m.is_dir() || m.uid() != uid || m.mode() & 0o077 != 0 {
                return Err(Error::Storage);
            }
            Ok(())
        };
        check(&parent)?;
        let dir = parent.join("mrml-chatgpt-plan");
        match fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => (),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
            Err(_) => return Err(Error::Storage),
        }
        check(&dir)?;
        Ok(dir)
    }
    struct Schema(Raw, SecretApi);
    impl Schema {
        fn new() -> Result<Self> {
            let api = SecretApi::open()?;
            // SAFETY: strings remain alive through the call and the variadic list is NULL-terminated.
            let s = unsafe {
                (api.schema)(
                    c"org.mrml.ChatGPTPlan.v1".as_ptr(),
                    0,
                    c"record".as_ptr(),
                    0i32,
                    ptr::null::<c_char>(),
                )
            };
            if s.is_null() {
                Err(Error::Storage)
            } else {
                Ok(Self(s, api))
            }
        }
    }
    impl Drop for Schema {
        fn drop(&mut self) {
            // SAFETY: this owner releases the schema once while its library is still loaded.
            unsafe { (self.1.drop_schema)(self.0) }
        }
    }
    fn key_c(key: &str) -> Result<CString> {
        if !valid_key(key) {
            return Err(Error::Storage);
        }
        CString::new(key).map_err(|_| Error::Storage)
    }
    impl Store for Vault {
        fn read(&self, key: &str) -> Result<Option<String>> {
            let schema = Schema::new()?;
            let key = key_c(key)?;
            let mut error = ptr::null_mut();
            // SAFETY: the schema and key are live, the output slot is valid, and attributes end in NULL.
            let data = unsafe {
                (schema.1.lookup)(
                    schema.0,
                    ptr::null_mut(),
                    &mut error,
                    c"record".as_ptr(),
                    key.as_ptr(),
                    ptr::null::<c_char>(),
                )
            };
            if !error.is_null() {
                // SAFETY: libsecret returned a non-null owned GLib error.
                unsafe { (schema.1.free_error)(error) };
                return Err(Error::Storage);
            }
            if data.is_null() {
                return Ok(None);
            }
            // SAFETY: libsecret returned the owned, NUL-terminated password.
            let raw = unsafe { CStr::from_ptr(data) }.to_bytes();
            let result = if raw.len() <= LIMIT {
                std::str::from_utf8(raw)
                    .map(|s| Some(s.to_owned()))
                    .map_err(|_| Error::Storage)
            } else {
                Err(Error::Storage)
            };
            // SAFETY: this buffer was returned by lookup and is released once.
            unsafe { (schema.1.free_password)(data) };
            result
        }
        fn save(&self, key: &str, record: &str) -> Result<()> {
            if record.len() > LIMIT {
                return Err(Error::Storage);
            }
            let schema = Schema::new()?;
            let key = key_c(key)?;
            let value = CString::new(record).map_err(|_| Error::Storage)?;
            let mut error = ptr::null_mut();
            // SAFETY: all strings and the output slot remain live and the attributes end in NULL.
            let ok = unsafe {
                (schema.1.save)(
                    schema.0,
                    c"default".as_ptr(),
                    c"MRML ChatGPT session".as_ptr(),
                    value.as_ptr(),
                    ptr::null_mut(),
                    &mut error,
                    c"record".as_ptr(),
                    key.as_ptr(),
                    ptr::null::<c_char>(),
                )
            };
            if !error.is_null() {
                // SAFETY: libsecret returned a non-null owned GLib error.
                unsafe { (schema.1.free_error)(error) };
                return Err(Error::Storage);
            }
            if ok == 0 { Err(Error::Storage) } else { Ok(()) }
        }
    }
}
#[cfg(windows)]
mod platform {
    use super::*;
    use std::{
        ffi::c_void,
        io::{Read, Write},
        os::windows::{ffi::OsStringExt, fs::MetadataExt},
        ptr,
    };
    #[repr(C)]
    struct Blob {
        size: u32,
        data: *mut u8,
    }
    #[link(name = "crypt32", kind = "raw-dylib")]
    unsafe extern "system" {
        fn CryptProtectData(
            input: *const Blob,
            desc: *const u16,
            entropy: *const Blob,
            reserved: *const c_void,
            prompt: *const c_void,
            flags: u32,
            output: *mut Blob,
        ) -> i32;
        fn CryptUnprotectData(
            input: *const Blob,
            desc: *mut *mut u16,
            entropy: *const Blob,
            reserved: *const c_void,
            prompt: *const c_void,
            flags: u32,
            output: *mut Blob,
        ) -> i32;
    }
    #[link(name = "kernel32", kind = "raw-dylib")]
    unsafe extern "system" {
        fn LocalFree(mem: *mut c_void) -> *mut c_void;
    }
    #[link(name = "shell32", kind = "raw-dylib")]
    unsafe extern "system" {
        fn SHGetFolderPathW(
            window: *mut c_void,
            folder: i32,
            token: *mut c_void,
            flags: u32,
            path: *mut u16,
        ) -> i32;
    }
    pub fn directory() -> Result<PathBuf> {
        let mut buffer = [0u16; 260];
        // SAFETY: SHGetFolderPathW receives a writable MAX_PATH UTF-16 buffer and no borrowed token.
        if unsafe {
            SHGetFolderPathW(
                ptr::null_mut(),
                0x001c,
                ptr::null_mut(),
                0,
                buffer.as_mut_ptr(),
            )
        } != 0
        {
            return Err(Error::Storage);
        }
        let end = buffer.iter().position(|v| *v == 0).ok_or(Error::Storage)?;
        let base = PathBuf::from(std::ffi::OsString::from_wide(&buffer[..end]));
        if !base.is_absolute() {
            return Err(Error::Storage);
        }
        let dir = base.join("MRML-ChatGPTPlan-v1");
        fs::create_dir_all(&dir).map_err(|_| Error::Storage)?;
        let m = fs::symlink_metadata(&dir).map_err(|_| Error::Storage)?;
        if !m.is_dir() || m.file_attributes() & 0x400 != 0 {
            return Err(Error::Storage);
        }
        Ok(dir)
    }
    fn transform(data: &[u8], protect: bool, key: &str) -> Result<Vec<u8>> {
        let purpose = format!("org.mrml.ChatGPTPlan.v1/{key}");
        let entropy = Blob {
            size: purpose.len() as u32,
            data: purpose.as_ptr().cast_mut(),
        };
        let input = Blob {
            size: u32::try_from(data.len()).map_err(|_| Error::Storage)?,
            data: data.as_ptr().cast_mut(),
        };
        let mut out = Blob {
            size: 0,
            data: ptr::null_mut(),
        };
        // SAFETY: both input blobs borrow live byte buffers and DPAPI writes the result to out.
        let ok = unsafe {
            if protect {
                CryptProtectData(
                    &input,
                    ptr::null(),
                    &entropy,
                    ptr::null(),
                    ptr::null(),
                    1,
                    &mut out,
                )
            } else {
                CryptUnprotectData(
                    &input,
                    ptr::null_mut(),
                    &entropy,
                    ptr::null(),
                    ptr::null(),
                    1,
                    &mut out,
                )
            }
        };
        if ok == 0 || out.data.is_null() {
            return Err(Error::Storage);
        }
        // SAFETY: DPAPI allocated out.data for exactly out.size bytes and ownership is local.
        let bytes = unsafe { std::slice::from_raw_parts_mut(out.data, out.size as usize) };
        let copy = bytes.to_vec();
        bytes.fill(0);
        // SAFETY: the only slice into the DPAPI result is finished and LocalFree releases it once.
        unsafe { LocalFree(out.data.cast()) };
        Ok(copy)
    }
    impl Store for Vault {
        fn read(&self, key: &str) -> Result<Option<String>> {
            if !valid_key(key) {
                return Err(Error::Storage);
            }
            let path = self.directory.join(format!("{key}.dpapi"));
            let meta = match fs::symlink_metadata(&path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(_) => return Err(Error::Storage),
                Ok(m) => m,
            };
            if !meta.is_file()
                || meta.file_attributes() & 0x400 != 0
                || meta.len() > (LIMIT + 8192) as u64
            {
                return Err(Error::Storage);
            }
            let mut data = Vec::new();
            File::open(path)
                .map_err(|_| Error::Storage)?
                .take((LIMIT + 8193) as u64)
                .read_to_end(&mut data)
                .map_err(|_| Error::Storage)?;
            if data.len() > LIMIT + 8192 {
                return Err(Error::Storage);
            }
            let plain = transform(&data, false, key)?;
            if plain.len() > LIMIT {
                return Err(Error::Storage);
            }
            String::from_utf8(plain)
                .map(Some)
                .map_err(|_| Error::Storage)
        }
        fn save(&self, key: &str, record: &str) -> Result<()> {
            if !valid_key(key) || record.len() > LIMIT {
                return Err(Error::Storage);
            }
            let encrypted = transform(record.as_bytes(), true, key)?;
            let temp = self.directory.join(format!(
                "pending-{}",
                crate::oauth::b64(&crate::oauth::random::<16>()?)
            ));
            let mut file = File::create_new(&temp).map_err(|_| Error::Storage)?;
            let result = (|| {
                file.write_all(&encrypted)?;
                file.sync_all()?;
                drop(file);
                fs::rename(&temp, self.directory.join(format!("{key}.dpapi")))
            })();
            if result.is_err() {
                let _ = fs::remove_file(temp);
            }
            result.map_err(|_| Error::Storage)
        }
    }
}
#[cfg(all(test, windows))]
mod tests {
    use super::*;
    #[test]
    fn dpapi_replaces_synthetic_record_and_binds_it_to_the_profile() {
        let dir = std::env::temp_dir().join(format!(
            "mrml-test-dpapi-{}",
            crate::oauth::b64(&crate::oauth::random::<12>().unwrap())
        ));
        fs::create_dir(&dir).unwrap();
        let vault = Vault {
            directory: dir.clone(),
            _lock: acquire_lock(&dir).unwrap(),
        };
        let key = "profile-fixture";
        let marker = "synthetic data for protected store test only";
        vault.save(key, marker).unwrap();
        let file = dir.join("profile-fixture.dpapi");
        let ciphertext = fs::read(&file).unwrap();
        assert!(
            !ciphertext
                .windows(marker.len())
                .any(|w| w == marker.as_bytes())
        );
        assert_eq!(vault.read(key).unwrap().as_deref(), Some(marker));
        vault.save(key, "synthetic replacement").unwrap();
        assert_eq!(
            vault.read(key).unwrap().as_deref(),
            Some("synthetic replacement")
        );
        let other = dir.join("profile-other.dpapi");
        fs::copy(&file, &other).unwrap();
        assert!(matches!(vault.read("profile-other"), Err(Error::Storage)));
        drop(vault);
        for f in [file, other, dir.join("session.lock")] {
            fs::remove_file(f).unwrap();
        }
        fs::remove_dir(dir).unwrap();
    }
}
