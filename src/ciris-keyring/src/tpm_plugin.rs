//! Runtime client for the **`ciris-tpm-plugin`** dylib (CIRISVerify#130, stage 3).
//!
//! `dlopen`s `libciris_tpm_plugin.{so,dylib,dll}` via [`libloading`], checks its
//! ABI version, and exposes safe `available` / `seal` / `unseal` over the
//! plugin's C ABI. This is what lets the keyring use TPM **without** linking
//! `tss-esapi` itself — so it builds on every target (incl. musl) and the wheel
//! cdylib carries no `libtss2` dependency. TPM is opportunistic: if the plugin
//! `.so` + libtss2 are present at runtime, sealing is hardware-backed; if not,
//! `TpmPlugin::load` returns [`KeyringError::NotSupported`]. A new key then
//! goes to another tier; a key already sealed under the plugin is not
//! opened from any other tier (the storage factory returns an error).
//!
//! ## Loading
//!
//! The `CIRIS_TPM_PLUGIN` environment variable names the plugin by an absolute
//! path; the Python packages that carry a plugin set it. Without it, Linux and
//! Android ask the dynamic loader for the library by its name, which looks in
//! the configured library directories (the working directory is one only where
//! `LD_LIBRARY_PATH` names it), and Windows looks beside the executable alone. The search of Windows and of
//! macOS for a bare name takes in the working directory, so neither is asked:
//! the plugin runs in this process and is handed keys to seal.
//!
//! ## ABI safety
//!
//! On load we call `ciris_tpm_plugin_abi_version` and **refuse** any version we
//! don't recognize (fail-closed: an unrecognized plugin is treated as "no TPM",
//! not blindly invoked). The resolved C function pointers are stored alongside
//! the owning `libloading::Library` in `TpmPlugin`, so they stay valid for
//! the loader's lifetime and are dropped together.

#![cfg(feature = "tpm-plugin")]

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use libloading::{Library, Symbol};

use crate::error::KeyringError;

/// The minimum plugin ABI this client understands (v1 = `available`/`seal`/
/// `unseal`/`free`).
const MIN_ABI_VERSION: u32 = 1;
/// The newest plugin ABI this client knows about (v2 = + the signer path). The
/// client accepts any version in `[MIN, CURRENT]` and resolves newer ops lazily
/// (a v1 plugin simply lacks the signer symbols → those methods fail-closed); it
/// refuses a version `> CURRENT` it can't reason about (fail-closed = "no TPM").
const CURRENT_ABI_VERSION: u32 = 3;

/// Plugin C ABI return codes (mirror `ciris-tpm-plugin`).
const CIRIS_TPM_OK: i32 = 0;

type AbiVersionFn = unsafe extern "C" fn() -> u32;
type AvailableFn = unsafe extern "C" fn() -> i32;
type BlobOpFn = unsafe extern "C" fn(*const u8, usize, *mut *mut u8, *mut usize) -> i32;
/// Signer-create: no input, one out-buffer (the key blob).
type CreateFn = unsafe extern "C" fn(*mut *mut u8, *mut usize) -> i32;
/// Signer-sign: two inputs (key blob + data), one out-buffer (the signature).
type SignFn =
    unsafe extern "C" fn(*const u8, usize, *const u8, usize, *mut *mut u8, *mut usize) -> i32;
type FreeFn = unsafe extern "C" fn(*mut u8, usize);

fn err(reason: impl std::fmt::Display) -> KeyringError {
    KeyringError::HardwareError {
        reason: reason.to_string(),
    }
}

fn not_supported(reason: impl Into<String>) -> KeyringError {
    KeyringError::NotSupported {
        operation: reason.into(),
    }
}

/// Split the plugin's `u32_le(len)‖bytes` × 4 quote framing into a
/// [`PluginQuote`]. Mirrors the plugin's `frame_fields`.
fn parse_quote(mut framed: &[u8]) -> Result<PluginQuote, KeyringError> {
    let mut fields = Vec::with_capacity(4);
    while let Some((len, rest)) = framed.split_first_chunk::<4>() {
        let len = u32::from_le_bytes(*len) as usize;
        let (field, rest) = rest
            .split_at_checked(len)
            .ok_or_else(|| err("ciris-tpm-plugin quote framing truncated"))?;
        fields.push(field.to_vec());
        framed = rest;
    }
    if fields.len() != 4 || !framed.is_empty() {
        return Err(err(
            "ciris-tpm-plugin quote framing malformed (expected 4 fields)",
        ));
    }
    let mut it = fields.into_iter();
    Ok(PluginQuote {
        quoted: it.next().unwrap(),
        signature: it.next().unwrap(),
        pcr_selection: it.next().unwrap(),
        ak_public_key: it.next().unwrap(),
    })
}

/// The dylib base name for the current platform.
fn plugin_lib_name() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "ciris_tpm_plugin.dll"
    }
    #[cfg(target_os = "macos")]
    {
        "libciris_tpm_plugin.dylib"
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        "libciris_tpm_plugin.so"
    }
}

/// Open the plugin library.
///
/// On Windows the DLLs the plugin is linked with (tss2-esys, tss2-sys,
/// tss2-mu, tss2-tctildr and libcrypto) are looked for in the plugin's own
/// folder, beside the executable and in the system's folder, and not in the
/// working directory or on `PATH`.
///
/// # Safety
/// As [`Library::new`]: loading runs the library's initialisers.
unsafe fn open_library(path: &std::ffi::OsStr) -> Result<Library, libloading::Error> {
    #[cfg(windows)]
    {
        use libloading::os::windows as win;
        win::Library::load_with_flags(
            path,
            win::LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | win::LOAD_LIBRARY_SEARCH_DEFAULT_DIRS,
        )
        .map(Into::into)
    }
    #[cfg(not(windows))]
    {
        Library::new(path)
    }
}

/// The library through which tpm2-tss reaches the Windows TPM service, from
/// the plugin's folder. tpm2-tss asks for it by its bare name when a context
/// is opened, and Windows answers that with the one already loaded instead of
/// searching the working directory and `PATH`.
#[cfg(windows)]
fn windows_tpm_interface(plugin: &std::ffi::OsStr) -> Option<Library> {
    let path = std::path::Path::new(plugin).with_file_name("tss2-tcti-tbs.dll");
    // SAFETY: as in `load_from`: part of the plugin, in the plugin's folder.
    unsafe { open_library(path.as_os_str()) }.ok()
}

/// Where the plugin is loaded from: `CIRIS_TPM_PLUGIN` where it is set and not
/// empty, else beside the executable on Windows, else the library's name.
/// [`TpmPlugin::load_from`] says which of these it loads.
pub fn plugin_path() -> OsString {
    if let Some(p) = std::env::var_os("CIRIS_TPM_PLUGIN").filter(|p| !p.is_empty()) {
        return p;
    }
    #[cfg(windows)]
    if let Some(dir) = std::env::current_exe()
        .ok()
        .as_deref()
        .and_then(std::path::Path::parent)
    {
        return dir.join(plugin_lib_name()).into_os_string();
    }
    OsString::from(plugin_lib_name())
}

/// Whether the system finds `path` without looking in the working directory:
/// an absolute path, or on Linux and Android the plugin's name alone.
fn names_one_place(path: &std::ffi::OsStr) -> bool {
    let loader_keeps_out = cfg!(any(target_os = "linux", target_os = "android"));
    std::path::Path::new(path).is_absolute() || (loader_keeps_out && path == plugin_lib_name())
}

/// A loaded `ciris-tpm-plugin` instance — the resolved C ABI behind a safe API.
pub struct TpmPlugin {
    // The owning library: the resolved fn pointers below are valid only while it
    // is loaded, so it must outlive them — kept in the same struct.
    _lib: Library,
    #[cfg(windows)]
    _tpm_interface: Option<Library>,
    available: AvailableFn,
    seal: BlobOpFn,
    unseal: BlobOpFn,
    // Signer path (ABI v2): None on an older v1 plugin → those methods
    // fail-closed with NotSupported.
    signer_create: Option<CreateFn>,
    signer_public: Option<BlobOpFn>,
    signer_sign: Option<SignFn>,
    // Quote/attestation path (ABI v3): None on a v1/v2 plugin.
    ak_create: Option<CreateFn>,
    // `quote` has the same (in, in, out) signature as `signer_sign`.
    quote: Option<SignFn>,
    ek_certificate: Option<CreateFn>,
    free: FreeFn,
}

/// A parsed TPM quote from [`TpmPlugin::quote`].
#[derive(Debug, Clone)]
pub struct PluginQuote {
    /// The marshalled `TPMS_ATTEST` quoted structure.
    pub quoted: Vec<u8>,
    /// Raw ECDSA `r ‖ s` over the quote (verify under `ak_public_key`).
    pub signature: Vec<u8>,
    /// PCR-selection bitmap (PCRs 0-7 → `0xFF`).
    pub pcr_selection: Vec<u8>,
    /// The AK's SEC1-uncompressed public key (`0x04 ‖ X ‖ Y`).
    pub ak_public_key: Vec<u8>,
}

/// Whether a plugin in this process has reached a TPM.
static REACHED: AtomicBool = AtomicBool::new(false);

/// Whether this process reaches a TPM through the plugin.
///
/// A yes is kept, from whichever plugin gave it: this is asked each time a key
/// is described, each asking loads the plugin, and a TPM that is busy for a
/// moment is no reason to call a key sealed in it a software key. A no is asked
/// again.
#[allow(dead_code)] // only Linux and Windows have a TPM to ask for
pub(crate) fn reached() -> bool {
    REACHED.load(Ordering::Relaxed) || TpmPlugin::load().is_ok_and(|p| p.available())
}

impl TpmPlugin {
    /// `dlopen` the plugin and verify its ABI version.
    ///
    /// # Errors
    /// [`KeyringError::NotSupported`] if the plugin dylib is absent / unloadable
    /// (the expected "no TPM plugin here" case — the caller falls back to
    /// software), or its ABI version is unrecognized;
    /// [`KeyringError::HardwareError`] if a required symbol is missing.
    pub fn load() -> Result<Self, KeyringError> {
        Self::load_from(plugin_path())
    }

    /// `dlopen` the plugin at an explicit path (the [`Self::load`] core; lets
    /// tests point at a known path without mutating the process-global env).
    /// The path is absolute, or on Linux and Android the plugin's name alone;
    /// no other is loaded, since it would be looked for in the working
    /// directory.
    ///
    /// # Errors
    /// As [`Self::load`].
    pub fn load_from(path: impl AsRef<std::ffi::OsStr>) -> Result<Self, KeyringError> {
        let path = path.as_ref();
        if !names_one_place(path) {
            return Err(not_supported(format!(
                "ciris-tpm-plugin is loaded from an absolute path, which CIRIS_TPM_PLUGIN names; \
                 {} is none",
                PathBuf::from(path).display()
            )));
        }
        // SAFETY: loading a trusted, version-checked plugin. The library is kept
        // alive in the returned struct.
        let lib = unsafe { open_library(path) }.map_err(|e| {
            not_supported(format!(
                "ciris-tpm-plugin not loadable ({}): {e}",
                PathBuf::from(path).display()
            ))
        })?;

        // Resolve + copy out the fn pointers (fn pointers are Copy; they remain
        // valid for `lib`'s lifetime, which the struct owns).
        let abi_version = unsafe {
            let s: Symbol<AbiVersionFn> = lib
                .get(b"ciris_tpm_plugin_abi_version\0")
                .map_err(|e| err(format!("plugin missing abi_version symbol: {e}")))?;
            *s
        };
        let version = unsafe { abi_version() };
        if !(MIN_ABI_VERSION..=CURRENT_ABI_VERSION).contains(&version) {
            return Err(not_supported(format!(
                "ciris-tpm-plugin ABI v{version} unsupported (this build speaks v{MIN_ABI_VERSION}..=v{CURRENT_ABI_VERSION})"
            )));
        }

        let available = unsafe {
            *lib.get::<AvailableFn>(b"ciris_tpm_available\0")
                .map_err(|e| err(format!("plugin missing available symbol: {e}")))?
        };
        let seal = unsafe {
            *lib.get::<BlobOpFn>(b"ciris_tpm_seal\0")
                .map_err(|e| err(format!("plugin missing seal symbol: {e}")))?
        };
        let unseal = unsafe {
            *lib.get::<BlobOpFn>(b"ciris_tpm_unseal\0")
                .map_err(|e| err(format!("plugin missing unseal symbol: {e}")))?
        };
        let free = unsafe {
            *lib.get::<FreeFn>(b"ciris_tpm_free\0")
                .map_err(|e| err(format!("plugin missing free symbol: {e}")))?
        };

        // Signer path (ABI v2): optional — absent on a v1 plugin. Resolve all
        // three or none (a partial set is a malformed plugin → treat as absent).
        let (signer_create, signer_public, signer_sign) = if version >= 2 {
            // SAFETY: a v2 plugin declares all three; copy out the fn pointers.
            unsafe {
                let c = lib.get::<CreateFn>(b"ciris_tpm_signer_create\0").ok();
                let p = lib.get::<BlobOpFn>(b"ciris_tpm_signer_public\0").ok();
                let s = lib.get::<SignFn>(b"ciris_tpm_signer_sign\0").ok();
                match (c, p, s) {
                    (Some(c), Some(p), Some(s)) => (Some(*c), Some(*p), Some(*s)),
                    _ => (None, None, None),
                }
            }
        } else {
            (None, None, None)
        };

        // Quote/attestation path (ABI v3): optional. Same all-or-none discipline.
        let (ak_create, quote, ek_certificate) = if version >= 3 {
            // SAFETY: a v3 plugin declares all three; copy out the fn pointers.
            unsafe {
                let a = lib.get::<CreateFn>(b"ciris_tpm_ak_create\0").ok();
                let q = lib.get::<SignFn>(b"ciris_tpm_quote\0").ok();
                let e = lib.get::<CreateFn>(b"ciris_tpm_ek_certificate\0").ok();
                match (a, q, e) {
                    (Some(a), Some(q), Some(e)) => (Some(*a), Some(*q), Some(*e)),
                    _ => (None, None, None),
                }
            }
        } else {
            (None, None, None)
        };

        Ok(Self {
            _lib: lib,
            #[cfg(windows)]
            _tpm_interface: windows_tpm_interface(path),
            available,
            seal,
            unseal,
            signer_create,
            signer_public,
            signer_sign,
            ak_create,
            quote,
            ek_certificate,
            free,
        })
    }

    /// Whether the plugin reports a usable TPM device at runtime.
    #[must_use]
    pub fn available(&self) -> bool {
        // SAFETY: resolved, version-checked C fn taking no args.
        let available = unsafe { (self.available)() == 1 };
        if available {
            REACHED.store(true, Ordering::Relaxed);
        }
        available
    }

    /// Seal `input` under the TPM SRK; returns the opaque sealed blob.
    ///
    /// # Errors
    /// [`KeyringError::HardwareError`] if the TPM op fails.
    pub fn seal(&self, input: &[u8]) -> Result<Vec<u8>, KeyringError> {
        self.blob_op(self.seal, input, "seal")
    }

    /// Unseal a blob produced by [`Self::seal`]; returns the plaintext.
    ///
    /// # Errors
    /// [`KeyringError::HardwareError`] if the TPM op fails.
    pub fn unseal(&self, blob: &[u8]) -> Result<Vec<u8>, KeyringError> {
        self.blob_op(self.unseal, blob, "unseal")
    }

    /// Whether this plugin exposes the signer path (ABI v2). A v1 plugin lacks
    /// it; the signer methods then fail-closed with [`KeyringError::NotSupported`].
    #[must_use]
    pub fn signer_supported(&self) -> bool {
        self.signer_create.is_some()
    }

    /// Create an ECDSA P-256 signing key in the TPM; returns its opaque,
    /// TPM-bound key blob (pass to [`Self::signer_public`] / [`Self::signer_sign`]).
    ///
    /// # Errors
    /// [`KeyringError::NotSupported`] on a v1 plugin; [`KeyringError::HardwareError`]
    /// if the TPM op fails.
    pub fn signer_create(&self) -> Result<Vec<u8>, KeyringError> {
        let op = self
            .signer_create
            .ok_or_else(|| not_supported("ciris-tpm-plugin has no signer path (ABI v1)"))?;
        let mut out: *mut u8 = std::ptr::null_mut();
        let mut out_len: usize = 0;
        // SAFETY: valid out-params; a successful op hands back a plugin-owned
        // buffer freed via `free`.
        let rc = unsafe { op(&mut out, &mut out_len) };
        self.finish(rc, out, out_len, "signer_create")
    }

    /// Return the SEC1-uncompressed public key (`0x04 ‖ X ‖ Y`, 65 bytes) of a
    /// signer key blob.
    ///
    /// # Errors
    /// [`KeyringError::NotSupported`] on a v1 plugin; [`KeyringError::HardwareError`]
    /// if the TPM op fails.
    pub fn signer_public(&self, key_blob: &[u8]) -> Result<Vec<u8>, KeyringError> {
        let op = self
            .signer_public
            .ok_or_else(|| not_supported("ciris-tpm-plugin has no signer path (ABI v1)"))?;
        self.blob_op(op, key_blob, "signer_public")
    }

    /// SHA-256-hash `data` and ECDSA-sign it with `key_blob`; returns raw
    /// `r(32) ‖ s(32)` (64 bytes).
    ///
    /// # Errors
    /// [`KeyringError::NotSupported`] on a v1 plugin; [`KeyringError::HardwareError`]
    /// if the TPM op fails.
    pub fn signer_sign(&self, key_blob: &[u8], data: &[u8]) -> Result<Vec<u8>, KeyringError> {
        let op = self
            .signer_sign
            .ok_or_else(|| not_supported("ciris-tpm-plugin has no signer path (ABI v1)"))?;
        let mut out: *mut u8 = std::ptr::null_mut();
        let mut out_len: usize = 0;
        // SAFETY: `key_blob`/`data` are valid slices; valid out-params.
        let rc = unsafe {
            op(
                key_blob.as_ptr(),
                key_blob.len(),
                data.as_ptr(),
                data.len(),
                &mut out,
                &mut out_len,
            )
        };
        self.finish(rc, out, out_len, "signer_sign")
    }

    /// Whether this plugin exposes the quote/attestation path (ABI v3).
    #[must_use]
    pub fn quote_supported(&self) -> bool {
        self.ak_create.is_some()
    }

    /// Create a restricted ECDSA P-256 attestation key (AK); returns its opaque,
    /// TPM-bound blob (pass to [`Self::quote`]).
    ///
    /// # Errors
    /// [`KeyringError::NotSupported`] on a v1/v2 plugin; [`KeyringError::HardwareError`]
    /// if the TPM op fails.
    pub fn ak_create(&self) -> Result<Vec<u8>, KeyringError> {
        let op = self
            .ak_create
            .ok_or_else(|| not_supported("ciris-tpm-plugin has no quote path (ABI < v3)"))?;
        let mut out: *mut u8 = std::ptr::null_mut();
        let mut out_len: usize = 0;
        // SAFETY: valid out-params.
        let rc = unsafe { op(&mut out, &mut out_len) };
        self.finish(rc, out, out_len, "ak_create")
    }

    /// Quote PCRs 0-7 under `ak_blob`, bound to `nonce`; returns the parsed
    /// [`PluginQuote`].
    ///
    /// # Errors
    /// [`KeyringError::NotSupported`] on a v1/v2 plugin; [`KeyringError::HardwareError`]
    /// if the TPM op fails or the framed result can't be parsed.
    pub fn quote(&self, ak_blob: &[u8], nonce: &[u8]) -> Result<PluginQuote, KeyringError> {
        let op = self
            .quote
            .ok_or_else(|| not_supported("ciris-tpm-plugin has no quote path (ABI < v3)"))?;
        let mut out: *mut u8 = std::ptr::null_mut();
        let mut out_len: usize = 0;
        // SAFETY: `ak_blob`/`nonce` are valid slices; valid out-params.
        let rc = unsafe {
            op(
                ak_blob.as_ptr(),
                ak_blob.len(),
                nonce.as_ptr(),
                nonce.len(),
                &mut out,
                &mut out_len,
            )
        };
        let framed = self.finish(rc, out, out_len, "quote")?;
        parse_quote(&framed)
    }

    /// Read the ECC EK certificate (X.509 DER) from NV.
    ///
    /// # Errors
    /// [`KeyringError::NotSupported`] on a v1/v2 plugin; [`KeyringError::HardwareError`]
    /// if the cert isn't provisioned or the read fails.
    pub fn ek_certificate(&self) -> Result<Vec<u8>, KeyringError> {
        let op = self
            .ek_certificate
            .ok_or_else(|| not_supported("ciris-tpm-plugin has no quote path (ABI < v3)"))?;
        let mut out: *mut u8 = std::ptr::null_mut();
        let mut out_len: usize = 0;
        // SAFETY: valid out-params.
        let rc = unsafe { op(&mut out, &mut out_len) };
        self.finish(rc, out, out_len, "ek_certificate")
    }

    fn blob_op(&self, op: BlobOpFn, input: &[u8], what: &str) -> Result<Vec<u8>, KeyringError> {
        let mut out: *mut u8 = std::ptr::null_mut();
        let mut out_len: usize = 0;
        // SAFETY: `input` is a valid slice; `out`/`out_len` are valid out-params;
        // a successful op hands back a plugin-owned buffer we free via `free`.
        let rc = unsafe { op(input.as_ptr(), input.len(), &mut out, &mut out_len) };
        self.finish(rc, out, out_len, what)
    }

    /// Common tail for every op: copy out the plugin-owned buffer, wipe it and
    /// give it back, whatever the return code. An older plugin does not wipe
    /// what it frees, and the buffer may hold an unsealed secret.
    fn finish(
        &self,
        rc: i32,
        out: *mut u8,
        out_len: usize,
        what: &str,
    ) -> Result<Vec<u8>, KeyringError> {
        let mut result = Vec::new();
        if !out.is_null() && out_len != 0 {
            // SAFETY: the plugin set both out-params to a buffer of its own
            // (they were null and 0 before the call). It is ours until `free`.
            unsafe {
                let buffer = std::slice::from_raw_parts_mut(out, out_len);
                if rc == CIRIS_TPM_OK {
                    result.extend_from_slice(buffer);
                }
                zeroize::Zeroize::zeroize(buffer);
                (self.free)(out, out_len);
            }
        }
        if rc != CIRIS_TPM_OK {
            return Err(err(format!("ciris-tpm-plugin {what} failed (code {rc})")));
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_quote_is_four_fields_and_no_more() {
        let field = |bytes: &[u8]| {
            let mut framed = u32::try_from(bytes.len()).unwrap().to_le_bytes().to_vec();
            framed.extend_from_slice(bytes);
            framed
        };
        let four = [field(b"q"), field(b"sig"), field(b""), field(b"key")].concat();
        let quote = parse_quote(&four).unwrap();
        assert_eq!(quote.quoted, b"q");
        assert_eq!(quote.signature, b"sig");
        assert!(quote.pcr_selection.is_empty());
        assert_eq!(quote.ak_public_key, b"key");

        // Fewer, more, a cut one, and a length no buffer has.
        let past_the_end = [&four[..], &[0xFF; 4]].concat();
        for bad in [
            &four[..5],
            &[four.clone(), field(b"x")].concat(),
            &four[..four.len() - 1],
            &past_the_end,
            &[0xFF; 5],
        ] {
            assert!(parse_quote(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn missing_plugin_is_not_supported_not_a_crash() {
        // A path that doesn't resolve → load() must degrade to NotSupported (the
        // software-fallback signal), never panic. Uses load_from (no global env
        // mutation) so it can't race other tests in this binary.
        let err = TpmPlugin::load_from("/nonexistent/libciris_tpm_plugin.so").err();
        assert!(
            matches!(err, Some(KeyringError::NotSupported { .. })),
            "missing plugin must be NotSupported, got {err:?}"
        );
    }

    /// Loads a built plugin when `CIRIS_TPM_PLUGIN_LOAD_TEST` names one (the
    /// Windows plugin workflow sets it): the library and its dependent DLLs
    /// load, the ABI is accepted, and `available()` answers without panicking.
    /// A runner with no TPM answers `false`; that is not a failure.
    #[test]
    fn built_plugin_loads_when_named() {
        let Some(path) = std::env::var_os("CIRIS_TPM_PLUGIN_LOAD_TEST") else {
            return;
        };
        let plugin = TpmPlugin::load_from(&path)
            .unwrap_or_else(|e| panic!("plugin {path:?} must load: {e:?}"));
        println!(
            "ciris-tpm-plugin loaded; available() = {}",
            plugin.available()
        );
    }

    /// What is looked for in the working directory is not loaded, also where a
    /// file of that name is there.
    #[test]
    fn a_path_from_the_working_directory_is_not_loaded() {
        for path in [
            "./libciris_tpm_plugin.so",
            "target/debug/libciris_tpm_plugin.so",
            "Cargo.toml",
            "",
        ] {
            let refused = TpmPlugin::load_from(path).err();
            assert!(
                matches!(&refused, Some(KeyringError::NotSupported { operation })
                    if operation.contains("absolute path")),
                "{path:?}: {refused:?}"
            );
        }
        let by_name = names_one_place(plugin_lib_name().as_ref());
        assert_eq!(
            by_name,
            cfg!(any(target_os = "linux", target_os = "android"))
        );
    }

    /// With no variable set: beside the executable on Windows, else the
    /// library's name. (Setting the variable here would race other tests.)
    #[test]
    fn the_default_path_is_one_the_loader_may_take() {
        if std::env::var_os("CIRIS_TPM_PLUGIN").is_none() {
            let path = plugin_path();
            assert!(path.to_string_lossy().ends_with(plugin_lib_name()));
            assert_eq!(std::path::Path::new(&path).is_absolute(), cfg!(windows));
        }
    }
}
