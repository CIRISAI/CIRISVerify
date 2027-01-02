//! YubiKey / PKCS#11 hardware-token signer — real `C_Sign` over a physical
//! token (CIRISVerify#80, the "with my YubiKey" path).
//!
//! `Pkcs11Config` is always available (it is just data — CIRISServer builds it
//! from env/config). The real signing path (`Pkcs11Signer`) is behind the
//! **`pkcs11`** feature, which pulls in `cryptoki` (the parsec PKCS#11
//! wrapper). Without the feature, `open_pkcs11_signer` honestly returns
//! `KeyringError::NotSupported` — there is no token on a CI box.
//!
//! ## Algorithms
//!
//! The federation user identity is **Ed25519** (the owner-binding's classical
//! half), signed via `CKM_EDDSA` over the preimage directly — byte-identical to
//! the software `crate::software::Ed25519SoftwareSigner`. A P-256 PIV key is
//! also supported (`CKM_ECDSA` over `SHA-256(preimage)`, returning the raw
//! `r ‖ s` the `ciris_crypto` P-256 verifier expects) for tokens provisioned
//! that way, but Ed25519 is the federation default.
//!
//! ## How a YubiKey is reached
//!
//! Point `Pkcs11Config::module_path` at the token's PKCS#11 module — Yubico's
//! `libykcs11` (PIV) or OpenSC's `opensc-pkcs11.so` — set the user PIN and a key
//! selector, and `open_pkcs11_signer` logs in, locates the key, and reads its
//! public key. Each `HardwareSigner::sign` opens a session, logs in, and runs
//! `C_Sign` on the token — **the private key never leaves the hardware**.
//!
//! ## Selecting a YubiKey PIV slot — prefer `CKA_ID` (CIRISVerify#112)
//!
//! ykcs11 names objects **per class**, so a single `CKA_LABEL` cannot match both
//! the private and public halves of a slot: slot `9c` is `"Private key for
//! Digital Signature"` / `"Public key for Digital Signature"` / `"X.509
//! Certificate for Digital Signature"`. Only `CKA_ID` is identical across the
//! triple (`9a→01, 9c→02, 9d→03, 9e→04`). So the robust selector is
//! `Pkcs11Config { key_id: Some(vec![0x02]), key_label: None, .. }` for slot 9c.
//! A `key_label` naming the **private** object still works: `open` finds the
//! private key with it, reads its `CKA_ID`, and resolves the public key by that
//! id (never by the private label). Tokens with no `CKA_ID` fall back to the
//! label path.

use std::path::PathBuf;

use crate::error::KeyringError;
#[cfg(not(feature = "pkcs11"))]
use crate::signer::HardwareSigner;
use crate::types::ClassicalAlgorithm;

/// How to reach a user-identity signing key on a PKCS#11 hardware token.
/// Always available (data only); the signer is `pkcs11`-feature-gated.
#[derive(Clone, PartialEq, Eq)]
pub struct Pkcs11Config {
    /// Filesystem path to the token's PKCS#11 module (`.so`/`.dll`/`.dylib`),
    /// e.g. `libykcs11.so` (Yubico PIV) or `opensc-pkcs11.so`.
    pub module_path: PathBuf,
    /// The token's user PIN. Held in memory for the signer's lifetime (a token
    /// requires login per session); supply a per-use PIN if that is too broad.
    pub user_pin: Option<String>,
    /// `CKA_LABEL` of the key object to use (e.g. the PIV slot's label).
    pub key_label: Option<String>,
    /// `CKA_ID` of the key object (an alternative to `key_label`).
    pub key_id: Option<Vec<u8>>,
    /// Which token slot to use (index into `get_slots_with_token()`); default 0.
    pub slot_index: usize,
}

/// Says whether there is a PIN, and never which.
impl std::fmt::Debug for Pkcs11Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pkcs11Config")
            .field("module_path", &self.module_path)
            .field("user_pin", &self.user_pin.as_ref().map(|_| "set"))
            .field("key_label", &self.key_label)
            .field("key_id", &self.key_id)
            .field("slot_index", &self.slot_index)
            .finish()
    }
}

impl Pkcs11Config {
    /// A minimal config: module + PIN + key label, first slot.
    #[must_use]
    pub fn new(
        module_path: impl Into<PathBuf>,
        user_pin: impl Into<String>,
        key_label: impl Into<String>,
    ) -> Self {
        Self {
            module_path: module_path.into(),
            user_pin: Some(user_pin.into()),
            key_label: Some(key_label.into()),
            key_id: None,
            slot_index: 0,
        }
    }
}

/// A read-only inventory of a PKCS#11 token — its identity plus the key
/// objects on it — so an operator can discover the `CKA_LABEL` / `CKA_ID` to
/// sign with (the `ciris-verify token probe` CLI surface). Data only; the
/// probe *function* is `pkcs11`-feature-gated.
#[derive(Debug, Clone)]
pub struct Pkcs11Probe {
    /// Every slot that currently has a token present.
    pub tokens: Vec<Pkcs11TokenInfo>,
    /// Key objects found in the selected slot (`Pkcs11Config::slot_index`).
    pub keys: Vec<Pkcs11KeyInfo>,
}

/// Identity of one present token (from `CK_TOKEN_INFO`).
#[derive(Debug, Clone)]
pub struct Pkcs11TokenInfo {
    /// Index into `get_slots_with_token()` (what `slot_index` selects).
    pub slot_index: usize,
    /// `manufacturerID` (e.g. `"Yubico (www.yubico.com)"`).
    pub manufacturer: String,
    /// `model` (e.g. `"YubiKey YK5"`).
    pub model: String,
    /// `serialNumber`.
    pub serial: String,
    /// Token `label`.
    pub label: String,
}

/// One key object on the token.
#[derive(Debug, Clone)]
pub struct Pkcs11KeyInfo {
    /// `"public"` or `"private"`.
    pub class: &'static str,
    /// `CKA_LABEL`, if set — what `Pkcs11Config::key_label` matches.
    pub label: Option<String>,
    /// `CKA_ID` as lowercase hex, if set — what `Pkcs11Config::key_id` matches.
    pub id_hex: Option<String>,
    /// `CKA_KEY_TYPE` rendered for humans (e.g. `"EC_EDWARDS"`, `"EC"`, `"RSA"`).
    pub key_type: String,
    /// The CIRIS federation algorithm this key type maps to, if any. `None`
    /// means the key is unusable as a federation owner-binding (e.g. RSA).
    pub ciris_algorithm: Option<ClassicalAlgorithm>,
}

/// Probe a PKCS#11 token: list present tokens and the key objects in the
/// selected slot. Read-only — it never writes to the device. Logs in only if
/// `Pkcs11Config::user_pin` is set (private-key objects are otherwise hidden).
///
/// # Errors
///
/// Module/token failures, or `NotSupported` without the `pkcs11` feature.
#[cfg(not(feature = "pkcs11"))]
pub fn probe_pkcs11(_config: &Pkcs11Config) -> Result<Pkcs11Probe, KeyringError> {
    Err(KeyringError::NotSupported {
        operation: "PKCS#11 probe: build with `--features pkcs11` and attach a token".into(),
    })
}

/// Open a [`HardwareSigner`] backed by a PKCS#11 token for the user identity
/// `alias`. With the `pkcs11` feature: real `cryptoki`. Without it: honest
/// [`KeyringError::NotSupported`].
///
/// # Errors
///
/// Token / module / login / key-lookup failures, or `NotSupported` when the
/// `pkcs11` feature is not compiled in.
#[cfg(not(feature = "pkcs11"))]
pub fn open_pkcs11_signer(
    alias: &str,
    _config: &Pkcs11Config,
) -> Result<Box<dyn HardwareSigner>, KeyringError> {
    Err(KeyringError::NotSupported {
        operation: format!(
            "PKCS#11 token signing (alias={alias}): build with `--features pkcs11` \
             (cryptoki) and a physical token (CIRISVerify#80)"
        ),
    })
}

#[cfg(feature = "pkcs11")]
pub use real::{open_pkcs11_signer, probe_pkcs11, Pkcs11Signer};

#[cfg(feature = "pkcs11")]
mod real {
    use super::{KeyringError, Pkcs11Config};
    use crate::signer::{HardwareSigner, KeyGenConfig};
    use crate::types::{
        ClassicalAlgorithm, HardwareType, PlatformAttestation, SoftwareAttestation,
        StorageDescriptor,
    };

    use async_trait::async_trait;
    use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
    use cryptoki::mechanism::eddsa::{EddsaParams, EddsaSignatureScheme};
    use cryptoki::mechanism::Mechanism;
    use cryptoki::object::{Attribute, AttributeType, KeyType, ObjectClass, ObjectHandle};
    use cryptoki::session::{Session, UserType};
    use cryptoki::slot::Slot;
    use cryptoki::types::AuthPin;
    use sha2::{Digest, Sha256};

    fn err(reason: impl std::fmt::Display) -> KeyringError {
        KeyringError::HardwareError {
            reason: reason.to_string(),
        }
    }

    /// Map a `C_Sign (EdDSA)` failure to a keyring error.
    ///
    /// ykcs11 `CKM_EDDSA` is single-part with a bounded input, so a large
    /// preimage returns `CKR_DATA_LEN_RANGE`; that case gets an actionable
    /// message (CIRISVerify#113). Match the return-value variant, never the
    /// `Display` text: cryptoki prints the spec's description ("The plaintext
    /// input data … has a bad length"), not the code name.
    fn eddsa_sign_error(e: &cryptoki::error::Error, preimage_len: usize) -> KeyringError {
        use cryptoki::error::{Error, RvError};
        if matches!(e, Error::Pkcs11(RvError::DataLenRange, _)) {
            err(format!(
                "C_Sign (EdDSA): preimage is {preimage_len} bytes — exceeds the token's \
                 single-shot EdDSA input limit; keep the signed preimage small \
                 (e.g. sign a hash-commitment, not inline certs)"
            ))
        } else {
            err(format!("C_Sign (EdDSA): {e}"))
        }
    }

    /// A signer whose private key lives on a PKCS#11 token (YubiKey PIV).
    pub struct Pkcs11Signer {
        ctx: Pkcs11,
        slot: Slot,
        config: Pkcs11Config,
        alias: String,
        algorithm: ClassicalAlgorithm,
        public_key: Vec<u8>,
        /// The slot's `CKA_ID`, resolved at open from the private key — the
        /// portable join key across the `{private, public, certificate}` triple.
        /// `None` for a token that exposes no `CKA_ID` (legacy label-only path).
        resolved_id: Option<Vec<u8>>,
    }

    impl Pkcs11Signer {
        /// Initialize the module, log in, locate the key, read its public key.
        fn open(alias: &str, config: &Pkcs11Config) -> Result<Self, KeyringError> {
            let ctx = Pkcs11::new(&config.module_path)
                .map_err(|e| err(format!("load PKCS#11 module: {e}")))?;
            ctx.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
                .map_err(|e| err(format!("C_Initialize: {e}")))?;
            let slots = ctx
                .get_slots_with_token()
                .map_err(|e| err(format!("get_slots_with_token: {e}")))?;
            let slot = *slots
                .get(config.slot_index)
                .ok_or_else(|| err(format!("no token in slot index {}", config.slot_index)))?;

            // Read the public key + key type in a logged-in session, then drop it.
            let (algorithm, public_key, resolved_id) = {
                let session = ctx
                    .open_ro_session(slot)
                    .map_err(|e| err(format!("open session: {e}")))?;
                login(&session, config)?;
                // ykcs11 labels objects PER CLASS — the caller's `key_label` names
                // the PRIVATE object ("Private key for Digital Signature"), whose
                // public counterpart carries a *different* label ("Public key for
                // …"). Only `CKA_ID` is shared across the slot's {private, public,
                // certificate} triple. So find the private key with the caller's
                // config, read its `CKA_ID`, and resolve the public key by that id
                // — never by the (private-key) label, which matches no public
                // object and used to fail `open()` with `KeyNotFound`
                // (CIRISVerify#112).
                let priv_handle = find_key(&session, config, ObjectClass::PRIVATE_KEY)?;
                let resolved_id = read_key_id(&session, priv_handle)
                    .ok()
                    .filter(|id| !id.is_empty());
                let pub_handle = match &resolved_id {
                    Some(id) => find_object_by_class_id(&session, ObjectClass::PUBLIC_KEY, id)?,
                    // A token that exposes no `CKA_ID` (e.g. SoftHSM keyed by label
                    // only, where labels are not class-specific) — fall back to the
                    // legacy label lookup.
                    None => find_key(&session, config, ObjectClass::PUBLIC_KEY)?,
                };
                let key_type = read_key_type(&session, pub_handle)?;
                let algorithm = algorithm_for(key_type)?;
                let public_key = read_public_key(&session, pub_handle, algorithm)?;
                (algorithm, public_key, resolved_id)
            };

            Ok(Self {
                ctx,
                slot,
                config: config.clone(),
                alias: alias.to_string(),
                algorithm,
                public_key,
                resolved_id,
            })
        }

        fn sign_on_token(&self, data: &[u8]) -> Result<Vec<u8>, KeyringError> {
            let session = self
                .ctx
                .open_ro_session(self.slot)
                .map_err(|e| err(format!("open session: {e}")))?;
            login(&session, &self.config)?;
            // Resolve the private key by the `CKA_ID` we pinned at open (the same
            // join key used for the public lookup), so the per-class label
            // asymmetry never bites here either (#112). Legacy no-`CKA_ID` tokens
            // keep the label path.
            let priv_handle = match &self.resolved_id {
                Some(id) => find_object_by_class_id(&session, ObjectClass::PRIVATE_KEY, id)?,
                None => find_key(&session, &self.config, ObjectClass::PRIVATE_KEY)?,
            };
            match self.algorithm {
                // Ed25519: CKM_EDDSA signs the message directly (Ed25519 hashes
                // internally) — byte-identical to the software Ed25519 signer.
                ClassicalAlgorithm::Ed25519 => session
                    .sign(
                        &Mechanism::Eddsa(EddsaParams::new(EddsaSignatureScheme::Ed25519)),
                        priv_handle,
                        data,
                    )
                    .map_err(|e| eddsa_sign_error(&e, data.len())),
                // ECDSA P-256: CKM_ECDSA signs a pre-computed hash and returns
                // raw r‖s — prehash with SHA-256 to match the P-256 verifier.
                ClassicalAlgorithm::EcdsaP256 => {
                    let digest: [u8; 32] = Sha256::digest(data).into();
                    session
                        .sign(&Mechanism::Ecdsa, priv_handle, &digest)
                        .map_err(|e| err(format!("C_Sign (ECDSA): {e}")))
                },
                ClassicalAlgorithm::EcdsaP384 => Err(KeyringError::NotSupported {
                    operation: "PKCS#11 P-384 signing (federation key is Ed25519/P-256)".into(),
                }),
            }
        }
    }

    fn login(session: &Session, config: &Pkcs11Config) -> Result<(), KeyringError> {
        if let Some(pin) = &config.user_pin {
            session
                .login(UserType::User, Some(&AuthPin::new(pin.clone().into())))
                .map_err(|e| err(format!("C_Login: {e}")))?;
        }
        Ok(())
    }

    fn find_key(
        session: &Session,
        config: &Pkcs11Config,
        class: ObjectClass,
    ) -> Result<ObjectHandle, KeyringError> {
        let mut template = vec![Attribute::Class(class)];
        if let Some(label) = &config.key_label {
            template.push(Attribute::Label(label.as_bytes().to_vec()));
        }
        if let Some(id) = &config.key_id {
            template.push(Attribute::Id(id.clone()));
        }
        let handles = session
            .find_objects(&template)
            .map_err(|e| err(format!("find_objects: {e}")))?;
        handles
            .into_iter()
            .next()
            .ok_or_else(|| KeyringError::KeyNotFound {
                alias: config
                    .key_label
                    .clone()
                    .unwrap_or_else(|| "<by id>".to_string()),
            })
    }

    /// Read an object's `CKA_ID` — the portable identifier shared across a PIV
    /// slot's `{private, public, certificate}` triple (unlike `CKA_LABEL`, which
    /// ykcs11 makes class-specific). See CIRISVerify#112.
    fn read_key_id(session: &Session, handle: ObjectHandle) -> Result<Vec<u8>, KeyringError> {
        let attrs = session
            .get_attributes(handle, &[AttributeType::Id])
            .map_err(|e| err(format!("get_attributes(Id): {e}")))?;
        for a in attrs {
            if let Attribute::Id(id) = a {
                return Ok(id);
            }
        }
        Err(err("token did not return CKA_ID"))
    }

    /// Find a single object by `CKA_CLASS + CKA_ID` only (no label) — the robust
    /// PIV lookup, since ykcs11 labels differ per object class (CIRISVerify#112).
    fn find_object_by_class_id(
        session: &Session,
        class: ObjectClass,
        id: &[u8],
    ) -> Result<ObjectHandle, KeyringError> {
        let template = vec![Attribute::Class(class), Attribute::Id(id.to_vec())];
        session
            .find_objects(&template)
            .map_err(|e| err(format!("find_objects: {e}")))?
            .into_iter()
            .next()
            .ok_or_else(|| KeyringError::KeyNotFound {
                alias: format!("class={class:?} id={}", hex::encode(id)),
            })
    }

    fn read_key_type(session: &Session, handle: ObjectHandle) -> Result<KeyType, KeyringError> {
        let attrs = session
            .get_attributes(handle, &[AttributeType::KeyType])
            .map_err(|e| err(format!("get_attributes(KeyType): {e}")))?;
        for a in attrs {
            if let Attribute::KeyType(kt) = a {
                return Ok(kt);
            }
        }
        Err(err("token did not return CKA_KEY_TYPE"))
    }

    fn algorithm_for(key_type: KeyType) -> Result<ClassicalAlgorithm, KeyringError> {
        if key_type == KeyType::EC_EDWARDS {
            Ok(ClassicalAlgorithm::Ed25519)
        } else if key_type == KeyType::EC {
            Ok(ClassicalAlgorithm::EcdsaP256)
        } else {
            Err(KeyringError::NotSupported {
                operation: format!(
                    "PKCS#11 key type {key_type:?} (federation user identity is Ed25519 or P-256)"
                ),
            })
        }
    }

    /// Read the public key, decoding `CKA_EC_POINT` (a DER `OCTET STRING`):
    /// Ed25519 → the raw 32-byte key; P-256 → the 65-byte SEC1 point.
    fn read_public_key(
        session: &Session,
        handle: ObjectHandle,
        algorithm: ClassicalAlgorithm,
    ) -> Result<Vec<u8>, KeyringError> {
        let attrs = session
            .get_attributes(handle, &[AttributeType::EcPoint])
            .map_err(|e| err(format!("get_attributes(EcPoint): {e}")))?;
        let ec_point = attrs
            .into_iter()
            .find_map(|a| match a {
                Attribute::EcPoint(p) => Some(p),
                _ => None,
            })
            .ok_or_else(|| err("token did not return CKA_EC_POINT"))?;
        let point = unwrap_der_octet_string(&ec_point)?;
        let expected = match algorithm {
            ClassicalAlgorithm::Ed25519 => 32,
            ClassicalAlgorithm::EcdsaP256 => 65,
            ClassicalAlgorithm::EcdsaP384 => 0,
        };
        if expected != 0 && point.len() != expected {
            return Err(err(format!(
                "Ec_POINT decoded to {} bytes, expected {expected}",
                point.len()
            )));
        }
        Ok(point)
    }

    /// Unwrap a DER `OCTET STRING` (`0x04 len value`) — short form and `0x81`
    /// long form. PKCS#11 wraps the EC point this way.
    fn unwrap_der_octet_string(der: &[u8]) -> Result<Vec<u8>, KeyringError> {
        if der.len() < 2 || der[0] != 0x04 {
            return Err(err("CKA_EC_POINT is not a DER OCTET STRING"));
        }
        let (len, offset) = if der[1] < 0x80 {
            (der[1] as usize, 2)
        } else if der[1] == 0x81 && der.len() >= 3 {
            (der[2] as usize, 3)
        } else {
            return Err(err("CKA_EC_POINT has an unsupported DER length form"));
        };
        der.get(offset..offset + len)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| err("CKA_EC_POINT length exceeds the attribute value"))
    }

    /// Open a token-backed signer. See the module docs.
    ///
    /// # Errors
    /// Token/module/login/key-lookup failures.
    pub fn open_pkcs11_signer(
        alias: &str,
        config: &Pkcs11Config,
    ) -> Result<Box<dyn HardwareSigner>, KeyringError> {
        Ok(Box::new(Pkcs11Signer::open(alias, config)?))
    }

    /// Read-only token inventory. See [`super::probe_pkcs11`].
    ///
    /// # Errors
    /// Module/token enumeration failures.
    pub fn probe_pkcs11(config: &Pkcs11Config) -> Result<super::Pkcs11Probe, KeyringError> {
        let ctx = Pkcs11::new(&config.module_path)
            .map_err(|e| err(format!("load PKCS#11 module: {e}")))?;
        ctx.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
            .map_err(|e| err(format!("C_Initialize: {e}")))?;
        let slots = ctx
            .get_slots_with_token()
            .map_err(|e| err(format!("get_slots_with_token: {e}")))?;

        let mut tokens = Vec::new();
        for (i, slot) in slots.iter().enumerate() {
            let info = ctx
                .get_token_info(*slot)
                .map_err(|e| err(format!("get_token_info: {e}")))?;
            tokens.push(super::Pkcs11TokenInfo {
                slot_index: i,
                manufacturer: info.manufacturer_id().trim().to_string(),
                model: info.model().trim().to_string(),
                serial: info.serial_number().trim().to_string(),
                label: info.label().trim().to_string(),
            });
        }

        let mut keys = Vec::new();
        if let Some(slot) = slots.get(config.slot_index).copied() {
            let session = ctx
                .open_ro_session(slot)
                .map_err(|e| err(format!("open session: {e}")))?;
            // Private-key objects are only listable after C_Login; do it if a PIN
            // was supplied (best-effort — a probe with no PIN still lists pubkeys).
            let _ = login(&session, config);
            for (class, name) in [
                (ObjectClass::PUBLIC_KEY, "public"),
                (ObjectClass::PRIVATE_KEY, "private"),
            ] {
                let handles = session
                    .find_objects(&[Attribute::Class(class)])
                    .map_err(|e| err(format!("find_objects({name}): {e}")))?;
                for h in handles {
                    keys.push(read_key_info(&session, h, name));
                }
            }
        }

        Ok(super::Pkcs11Probe { tokens, keys })
    }

    /// Read a key object's label / id / type for the probe (tolerant — missing
    /// attributes just render as `None` / `"unknown"`).
    fn read_key_info(
        session: &Session,
        handle: ObjectHandle,
        class: &'static str,
    ) -> super::Pkcs11KeyInfo {
        let attrs = session
            .get_attributes(
                handle,
                &[
                    AttributeType::Label,
                    AttributeType::Id,
                    AttributeType::KeyType,
                ],
            )
            .unwrap_or_default();
        let mut label = None;
        let mut id_hex = None;
        let mut key_type = "unknown".to_string();
        let mut ciris_algorithm = None;
        for a in attrs {
            match a {
                Attribute::Label(bytes) => {
                    label = Some(String::from_utf8_lossy(&bytes).trim().to_string());
                },
                Attribute::Id(bytes) => {
                    id_hex = Some(bytes.iter().map(|b| format!("{b:02x}")).collect());
                },
                Attribute::KeyType(kt) => {
                    key_type = format!("{kt:?}");
                    ciris_algorithm = algorithm_for(kt).ok();
                },
                _ => {},
            }
        }
        super::Pkcs11KeyInfo {
            class,
            label,
            id_hex,
            key_type,
            ciris_algorithm,
        }
    }

    #[async_trait]
    impl HardwareSigner for Pkcs11Signer {
        fn algorithm(&self) -> ClassicalAlgorithm {
            self.algorithm
        }

        fn hardware_type(&self) -> HardwareType {
            HardwareType::ExternalSecureElement
        }

        async fn public_key(&self) -> Result<Vec<u8>, KeyringError> {
            Ok(self.public_key.clone())
        }

        async fn sign(&self, data: &[u8]) -> Result<Vec<u8>, KeyringError> {
            self.sign_on_token(data)
        }

        async fn attestation(&self) -> Result<PlatformAttestation, KeyringError> {
            // A YubiKey PIV can produce an attestation cert (slot f9); not yet
            // wired — report the honest external-token tier (NOT software).
            Ok(PlatformAttestation::Software(SoftwareAttestation {
                key_derivation: "pkcs11-external-token".into(),
                storage: "external-secure-element".into(),
                security_warning: "PKCS#11 attestation cert (PIV slot f9) not yet read".into(),
            }))
        }

        async fn generate_key(&self, _config: &KeyGenConfig) -> Result<(), KeyringError> {
            // Keys are provisioned on the token out-of-band (ykman/piv-tool); the
            // signer never generates the private key (it can't leave the token).
            Err(KeyringError::NotSupported {
                operation: "PKCS#11 in-band keygen — provision the key on the token (ykman)".into(),
            })
        }

        async fn key_exists(&self, alias: &str) -> Result<bool, KeyringError> {
            Ok(alias == self.alias)
        }

        async fn delete_key(&self, _alias: &str) -> Result<(), KeyringError> {
            Err(KeyringError::NotSupported {
                operation: "PKCS#11 key deletion — manage token objects with ykman".into(),
            })
        }

        fn current_alias(&self) -> &str {
            &self.alias
        }

        fn storage_descriptor(&self) -> StorageDescriptor {
            StorageDescriptor::Hardware {
                hardware_type: HardwareType::ExternalSecureElement,
                blob_path: None,
            }
        }
    }

    #[cfg(test)]
    mod sign_error_tests {
        use super::eddsa_sign_error;
        use crate::error::KeyringError;
        use cryptoki::context::Function;
        use cryptoki::error::{Error, RvError};

        fn reason(e: KeyringError) -> String {
            match e {
                KeyringError::HardwareError { reason } => reason,
                other => panic!("unexpected error kind: {other:?}"),
            }
        }

        #[test]
        fn data_len_range_is_actionable() {
            let e = Error::Pkcs11(RvError::DataLenRange, Function::Sign);
            // The old check matched on Display text; cryptoki never prints the
            // code name, so that check could not fire (dye: this must stay false).
            assert!(!e.to_string().contains("DATA_LEN_RANGE"));
            let r = reason(eddsa_sign_error(&e, 8104));
            assert!(r.contains("preimage is 8104 bytes"), "{r}");
            assert!(r.contains("single-shot EdDSA input limit"), "{r}");
        }

        #[test]
        fn other_errors_pass_through() {
            let e = Error::Pkcs11(RvError::PinIncorrect, Function::Sign);
            let r = reason(eddsa_sign_error(&e, 32));
            assert!(r.starts_with("C_Sign (EdDSA): "), "{r}");
            assert!(!r.contains("single-shot"), "{r}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_builder() {
        let c = Pkcs11Config::new("/usr/lib/libykcs11.so", "123456", "PIV AUTH key");
        assert_eq!(c.slot_index, 0);
        assert_eq!(c.user_pin.as_deref(), Some("123456"));
        assert!(c.key_label.is_some());
    }

    #[test]
    fn a_config_never_shows_its_pin() {
        let mut c = Pkcs11Config::new("/usr/lib/libykcs11.so", "123456", "PIV AUTH key");
        let shown = format!("{c:?} {c:#?}");
        assert!(!shown.contains("123456"), "{shown}");
        assert!(shown.contains(r#"user_pin: Some("set")"#), "{shown}");
        c.user_pin = None;
        assert!(format!("{c:?}").contains("user_pin: None"));
    }

    #[cfg(not(feature = "pkcs11"))]
    #[test]
    fn without_feature_is_not_supported() {
        let c = Pkcs11Config::new("/x.so", "0", "k");
        assert!(matches!(
            open_pkcs11_signer("user-1", &c),
            Err(KeyringError::NotSupported { .. })
        ));
    }

    /// **Live token test.** Requires a physical PKCS#11 token (YubiKey). Set:
    /// - `CIRIS_PKCS11_MODULE` — path to the module (`libykcs11.so` / `opensc-pkcs11.so`)
    /// - `CIRIS_PKCS11_PIN` — the user PIN
    /// - `CIRIS_PKCS11_KEY_LABEL` — the key object's `CKA_LABEL` (e.g. the PIV slot)
    /// - `CIRIS_PKCS11_SLOT` (optional) — slot index, default 0
    ///
    /// Run: `cargo test -p ciris-keyring --features pkcs11 -- --ignored pkcs11_live`.
    /// It opens the token, reads the public key, signs a test preimage on the
    /// device, and **verifies the signature** — the real end-to-end proof that
    /// the federation owner-binding can be custodied by the YubiKey.
    #[cfg(feature = "pkcs11")]
    #[tokio::test]
    #[ignore = "requires a physical PKCS#11 token; set CIRIS_PKCS11_* and pass --ignored"]
    async fn pkcs11_live_sign_and_verify() {
        use crate::types::ClassicalAlgorithm;

        let Ok(module) = std::env::var("CIRIS_PKCS11_MODULE") else {
            eprintln!("skip: set CIRIS_PKCS11_MODULE (+ _PIN, _KEY_LABEL)");
            return;
        };
        let cfg = Pkcs11Config {
            module_path: module.into(),
            user_pin: std::env::var("CIRIS_PKCS11_PIN").ok(),
            key_label: std::env::var("CIRIS_PKCS11_KEY_LABEL").ok(),
            key_id: None,
            slot_index: std::env::var("CIRIS_PKCS11_SLOT")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0),
        };

        let signer = open_pkcs11_signer("user-live", &cfg).expect("open token signer");
        let pubkey = signer.public_key().await.expect("read public key");
        let msg = b"ciris owner-binding test preimage";
        let sig = signer.sign(msg).await.expect("C_Sign on token");

        match signer.algorithm() {
            ClassicalAlgorithm::Ed25519 => {
                use ed25519_dalek::{Signature, Verifier, VerifyingKey};
                let vk = VerifyingKey::from_bytes(pubkey.as_slice().try_into().unwrap())
                    .expect("pubkey");
                vk.verify(msg, &Signature::from_slice(&sig).unwrap())
                    .expect("Ed25519 token signature MUST verify");
                println!(
                    "✓ YubiKey Ed25519 sign+verify OK ({}-byte pubkey)",
                    pubkey.len()
                );
            },
            ClassicalAlgorithm::EcdsaP256 => {
                use p256::ecdsa::signature::Verifier;
                use p256::ecdsa::{Signature, VerifyingKey};
                let vk = VerifyingKey::from_sec1_bytes(&pubkey).expect("pubkey");
                vk.verify(msg, &Signature::from_slice(&sig).unwrap())
                    .expect("P-256 token signature MUST verify");
                println!("✓ YubiKey P-256 sign+verify OK");
            },
            other => panic!("unexpected token algorithm: {other:?}"),
        }
    }

    /// **Live token probe: the single-shot `CKM_EDDSA` input cap.** Same
    /// `CIRIS_PKCS11_*` variables as `pkcs11_live_sign_and_verify`, and an
    /// Ed25519 key. Binary-searches the largest preimage the token signs in one
    /// `C_Sign`, verifying each signature, and prints it. With touch=always,
    /// expect about 14 touches.
    ///
    /// Run: `cargo test -p ciris-keyring --features pkcs11 -- --ignored pkcs11_live_eddsa_cap --nocapture`.
    #[cfg(feature = "pkcs11")]
    #[tokio::test]
    #[ignore = "requires a physical PKCS#11 token; set CIRIS_PKCS11_* and pass --ignored"]
    async fn pkcs11_live_eddsa_cap() {
        use crate::types::ClassicalAlgorithm;
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};

        let Ok(module) = std::env::var("CIRIS_PKCS11_MODULE") else {
            eprintln!("skip: set CIRIS_PKCS11_MODULE (+ _PIN, _KEY_LABEL)");
            return;
        };
        let cfg = Pkcs11Config {
            module_path: module.into(),
            user_pin: std::env::var("CIRIS_PKCS11_PIN").ok(),
            key_label: std::env::var("CIRIS_PKCS11_KEY_LABEL").ok(),
            key_id: None,
            slot_index: std::env::var("CIRIS_PKCS11_SLOT")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0),
        };
        let signer = open_pkcs11_signer("user-live-cap", &cfg).expect("open token signer");
        assert_eq!(
            signer.algorithm(),
            ClassicalAlgorithm::Ed25519,
            "the cap probe needs an Ed25519 key"
        );
        let pubkey = signer.public_key().await.expect("read public key");
        let vk = VerifyingKey::from_bytes(pubkey.as_slice().try_into().unwrap()).expect("pubkey");

        // Invariant: `lo` signs, `hi` is refused. 8104 bytes was refused on a
        // YubiKey 5 FIPS (2026-11-09).
        let (mut lo, mut hi) = (1usize, 16 * 1024usize);
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            let msg: Vec<u8> = (0..mid).map(|i| (i % 251) as u8).collect();
            match signer.sign(&msg).await {
                Ok(sig) => {
                    vk.verify(&msg, &Signature::from_slice(&sig).unwrap())
                        .expect("token signature MUST verify");
                    println!("  {mid} bytes: signed");
                    lo = mid;
                },
                Err(e) => {
                    println!("  {mid} bytes: refused ({e})");
                    hi = mid;
                },
            }
        }
        println!("single-shot CKM_EDDSA cap: {lo} bytes signs, {hi} bytes is refused");
    }
}
