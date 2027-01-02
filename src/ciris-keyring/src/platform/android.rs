//! Android Keystore/StrongBox hardware signer implementation.
//!
//! Uses JNI to access Android's hardware-backed keystore.
//! Supports both standard Keystore (TEE) and StrongBox (dedicated HSM).

use async_trait::async_trait;
use tracing::{debug, error, info, warn};

use crate::error::KeyringError;
use crate::signer::{HardwareSigner, KeyGenConfig};
use crate::types::{
    AndroidAttestation, ClassicalAlgorithm, HardwareType, PlatformAttestation, StorageDescriptor,
};

#[cfg(target_os = "android")]
use std::sync::OnceLock;

#[cfg(target_os = "android")]
use jni::{
    objects::{JByteArray, JObject, JObjectArray, JValue},
    JNIEnv, JavaVM,
};

/// Global JavaVM reference, set during JNI_OnLoad or explicit initialization.
#[cfg(target_os = "android")]
static JAVA_VM: OnceLock<JavaVM> = OnceLock::new();

/// Initialize the JNI subsystem with a JavaVM reference.
///
/// This must be called before any Android Keystore operations.
/// Typically called from JNI_OnLoad or from the Android app's initialization.
#[cfg(target_os = "android")]
pub fn init_jni(vm: JavaVM) -> Result<(), KeyringError> {
    info!("init_jni: initializing JavaVM reference");
    JAVA_VM.set(vm).map_err(|_| {
        error!("init_jni: JavaVM already initialized");
        KeyringError::HardwareNotAvailable {
            reason: "JavaVM already initialized".into(),
        }
    })
}

/// Get the cached JavaVM reference.
#[cfg(target_os = "android")]
pub fn get_java_vm() -> Option<&'static JavaVM> {
    JAVA_VM.get()
}

/// JNI_OnLoad - called automatically when the library is loaded by Android.
#[cfg(target_os = "android")]
#[no_mangle]
pub unsafe extern "system" fn JNI_OnLoad(
    vm: *mut jni::sys::JavaVM,
    _reserved: *mut std::ffi::c_void,
) -> jni::sys::jint {
    info!("JNI_OnLoad: CIRISVerify native library loaded");

    // Safety: vm pointer is provided by the JVM and is valid
    let vm = match JavaVM::from_raw(vm) {
        Ok(vm) => vm,
        Err(e) => {
            error!("JNI_OnLoad: failed to create JavaVM wrapper: {}", e);
            return jni::sys::JNI_ERR;
        },
    };

    if let Err(e) = init_jni(vm) {
        error!("JNI_OnLoad: failed to initialize JNI: {}", e);
        return jni::sys::JNI_ERR;
    }

    info!("JNI_OnLoad: JNI initialization complete");
    jni::sys::JNI_VERSION_1_6
}

/// Android Keystore signer using hardware-backed keys.
///
/// This implementation requires JNI access to the Android Keystore API.
/// Keys are generated in and never leave the hardware security module.
pub struct AndroidKeystoreSigner {
    /// Key alias in the Android Keystore
    alias: String,
    /// Whether StrongBox is available and being used
    use_strongbox: bool,
    /// Cached public key (exported from hardware)
    public_key: Option<Vec<u8>>,
}

impl AndroidKeystoreSigner {
    /// Create a new Android Keystore signer.
    pub fn new(alias: impl Into<String>, prefer_strongbox: bool) -> Result<Self, KeyringError> {
        let alias = alias.into();
        info!(
            alias = %alias,
            prefer_strongbox = prefer_strongbox,
            "AndroidKeystoreSigner::new - initializing"
        );

        #[cfg(target_os = "android")]
        {
            if get_java_vm().is_none() {
                warn!(
                    alias = %alias,
                    "JNI not initialized - call init_jni() or ensure library is loaded via System.loadLibrary()"
                );
            }
        }

        let use_strongbox = prefer_strongbox && Self::detect_strongbox().unwrap_or(false);

        info!(
            alias = %alias,
            use_strongbox = use_strongbox,
            "AndroidKeystoreSigner created"
        );

        Ok(Self {
            alias,
            use_strongbox,
            public_key: None,
        })
    }

    fn detect_strongbox() -> Result<bool, KeyringError> {
        #[cfg(target_os = "android")]
        {
            debug!("detect_strongbox: checking for StrongBox support");
            // StrongBox detection requires Context, default to false
            Ok(false)
        }

        #[cfg(not(target_os = "android"))]
        {
            debug!("detect_strongbox: not on Android platform");
            Err(KeyringError::NoPlatformSupport)
        }
    }

    /// The loaded `AndroidKeyStore`.
    #[cfg(target_os = "android")]
    pub fn get_keystore<'a>(env: &mut JNIEnv<'a>) -> Result<JObject<'a>, KeyringError> {
        debug!("get_keystore: loading AndroidKeyStore");

        let keystore_type = env.new_string("AndroidKeyStore").map_err(|e| {
            error!("get_keystore: failed to create string: {}", e);
            KeyringError::HardwareNotAvailable {
                reason: format!("JNI string creation failed: {}", e),
            }
        })?;

        let keystore_class = env.find_class("java/security/KeyStore").map_err(|e| {
            error!("get_keystore: failed to find KeyStore class: {}", e);
            KeyringError::HardwareNotAvailable {
                reason: format!("KeyStore class not found: {}", e),
            }
        })?;

        let keystore = env
            .call_static_method(
                keystore_class,
                "getInstance",
                "(Ljava/lang/String;)Ljava/security/KeyStore;",
                &[JValue::Object(&keystore_type.into())],
            )
            .map_err(|e| {
                error!("get_keystore: getInstance failed: {}", e);
                KeyringError::HardwareNotAvailable {
                    reason: format!("KeyStore.getInstance failed: {}", e),
                }
            })?;

        let keystore = keystore.l().map_err(|e| {
            error!("get_keystore: failed to convert result: {}", e);
            KeyringError::HardwareNotAvailable {
                reason: format!("KeyStore conversion failed: {}", e),
            }
        })?;

        env.call_method(
            &keystore,
            "load",
            "(Ljava/security/KeyStore$LoadStoreParameter;)V",
            &[JValue::Object(&JObject::null())],
        )
        .map_err(|e| {
            error!("get_keystore: load failed: {}", e);
            KeyringError::HardwareNotAvailable {
                reason: format!("KeyStore.load failed: {}", e),
            }
        })?;

        debug!("get_keystore: AndroidKeyStore loaded successfully");
        Ok(keystore)
    }

    /// The Keystore's certificate chain for this key, leaf first, each in DER.
    pub async fn get_attestation_chain(&self) -> Result<Vec<Vec<u8>>, KeyringError> {
        info!(alias = %self.alias, "get_attestation_chain called");

        #[cfg(target_os = "android")]
        {
            with_java(|env| {
                let keystore = Self::get_keystore(env)?;

                let alias_str = env.new_string(&self.alias).map_err(|e| {
                    KeyringError::HardwareNotAvailable {
                        reason: format!("JNI string creation failed: {}", e),
                    }
                })?;

                let chain = env
                    .call_method(
                        &keystore,
                        "getCertificateChain",
                        "(Ljava/lang/String;)[Ljava/security/cert/Certificate;",
                        &[JValue::Object(&alias_str.into())],
                    )
                    .map_err(|e| {
                        warn!(alias = %self.alias, "getCertificateChain failed: {}", e);
                        KeyringError::HardwareNotAvailable {
                            reason: format!("getCertificateChain failed: {}", e),
                        }
                    })?;

                let chain_obj = chain.l().map_err(|e| KeyringError::HardwareNotAvailable {
                    reason: format!("Certificate chain conversion failed: {}", e),
                })?;

                if chain_obj.is_null() {
                    debug!(alias = %self.alias, "No certificate chain found for alias");
                    return Ok(vec![]);
                }

                // Convert JObject to JObjectArray
                let chain_array: JObjectArray = chain_obj.into();
                let length = env.get_array_length(&chain_array).map_err(|e| {
                    KeyringError::HardwareNotAvailable {
                        reason: format!("Failed to get array length: {}", e),
                    }
                })? as usize;

                let mut result = Vec::with_capacity(length);
                for i in 0..length {
                    let cert = env
                        .get_object_array_element(&chain_array, i as i32)
                        .map_err(|e| KeyringError::HardwareNotAvailable {
                            reason: format!("Failed to get certificate at index {}: {}", i, e),
                        })?;

                    let encoded =
                        env.call_method(&cert, "getEncoded", "()[B", &[])
                            .map_err(|e| KeyringError::HardwareNotAvailable {
                                reason: format!("getEncoded failed: {}", e),
                            })?;

                    let encoded_obj =
                        encoded
                            .l()
                            .map_err(|e| KeyringError::HardwareNotAvailable {
                                reason: format!("Encoded conversion failed: {}", e),
                            })?;

                    let encoded_array: JByteArray = encoded_obj.into();
                    let bytes = env.convert_byte_array(encoded_array).map_err(|e| {
                        KeyringError::HardwareNotAvailable {
                            reason: format!("Byte array conversion failed: {}", e),
                        }
                    })?;

                    result.push(bytes);
                }

                info!(alias = %self.alias, chain_len = result.len(), "Attestation chain retrieved");
                Ok(result)
            })
        }

        #[cfg(not(target_os = "android"))]
        {
            error!("get_attestation_chain: not on Android platform");
            Err(KeyringError::NoPlatformSupport)
        }
    }

    /// Always an error: the app itself asks for a Play Integrity token.
    pub async fn get_play_integrity_token(&self) -> Result<String, KeyringError> {
        info!(alias = %self.alias, "get_play_integrity_token called");

        #[cfg(target_os = "android")]
        {
            warn!(
                alias = %self.alias,
                "Play Integrity should be called from app layer with proper Context"
            );
            Err(KeyringError::HardwareNotAvailable {
                reason: "Play Integrity API requires app-layer integration".into(),
            })
        }

        #[cfg(not(target_os = "android"))]
        {
            error!("get_play_integrity_token: not on Android platform");
            Err(KeyringError::NoPlatformSupport)
        }
    }

    #[cfg(target_os = "android")]
    async fn jni_sign(&self, data: &[u8]) -> Result<Vec<u8>, KeyringError> {
        info!(
            alias = %self.alias,
            data_len = data.len(),
            "jni_sign called"
        );

        with_java(|env| {
            let keystore = Self::get_keystore(env)?;

            let alias_str =
                env.new_string(&self.alias)
                    .map_err(|e| KeyringError::HardwareNotAvailable {
                        reason: format!("JNI string creation failed: {}", e),
                    })?;

            let entry = env
            .call_method(
                &keystore,
                "getEntry",
                "(Ljava/lang/String;Ljava/security/KeyStore$ProtectionParameter;)Ljava/security/KeyStore$Entry;",
                &[JValue::Object(&alias_str.into()), JValue::Object(&JObject::null())],
            )
            .map_err(|e| {
                error!(alias = %self.alias, "getEntry failed: {}", e);
                KeyringError::HardwareNotAvailable {
                    reason: format!("getEntry failed: {}", e),
                }
            })?;

            let entry = entry.l().map_err(|e| KeyringError::HardwareNotAvailable {
                reason: format!("Entry conversion failed: {}", e),
            })?;

            if entry.is_null() {
                error!(alias = %self.alias, "Key not found in keystore");
                return Err(KeyringError::HardwareNotAvailable {
                    reason: format!("Key '{}' not found in Android Keystore", self.alias),
                });
            }

            let private_key = env
                .call_method(&entry, "getPrivateKey", "()Ljava/security/PrivateKey;", &[])
                .map_err(|e| {
                    error!(alias = %self.alias, "getPrivateKey failed: {}", e);
                    KeyringError::HardwareNotAvailable {
                        reason: format!("getPrivateKey failed: {}", e),
                    }
                })?;

            let private_key = private_key
                .l()
                .map_err(|e| KeyringError::HardwareNotAvailable {
                    reason: format!("PrivateKey conversion failed: {}", e),
                })?;

            let algo_str = env.new_string("SHA256withECDSA").map_err(|e| {
                KeyringError::HardwareNotAvailable {
                    reason: format!("JNI string creation failed: {}", e),
                }
            })?;

            let sig_class = env.find_class("java/security/Signature").map_err(|e| {
                KeyringError::HardwareNotAvailable {
                    reason: format!("Signature class not found: {}", e),
                }
            })?;

            let signature = env
                .call_static_method(
                    sig_class,
                    "getInstance",
                    "(Ljava/lang/String;)Ljava/security/Signature;",
                    &[JValue::Object(&algo_str.into())],
                )
                .map_err(|e| KeyringError::HardwareNotAvailable {
                    reason: format!("Signature.getInstance failed: {}", e),
                })?;

            let signature = signature
                .l()
                .map_err(|e| KeyringError::HardwareNotAvailable {
                    reason: format!("Signature conversion failed: {}", e),
                })?;

            env.call_method(
                &signature,
                "initSign",
                "(Ljava/security/PrivateKey;)V",
                &[JValue::Object(&private_key)],
            )
            .map_err(|e| {
                error!(alias = %self.alias, "initSign failed: {}", e);
                KeyringError::HardwareNotAvailable {
                    reason: format!("initSign failed: {}", e),
                }
            })?;

            let data_array = env.byte_array_from_slice(data).map_err(|e| {
                KeyringError::HardwareNotAvailable {
                    reason: format!("Failed to create byte array: {}", e),
                }
            })?;

            env.call_method(
                &signature,
                "update",
                "([B)V",
                &[JValue::Object(&data_array)],
            )
            .map_err(|e| KeyringError::HardwareNotAvailable {
                reason: format!("update failed: {}", e),
            })?;

            let sig_bytes = env
                .call_method(&signature, "sign", "()[B", &[])
                .map_err(|e| {
                    error!(alias = %self.alias, "sign failed: {}", e);
                    KeyringError::HardwareNotAvailable {
                        reason: format!("sign failed: {}", e),
                    }
                })?;

            let sig_obj = sig_bytes
                .l()
                .map_err(|e| KeyringError::HardwareNotAvailable {
                    reason: format!("Signature bytes conversion failed: {}", e),
                })?;

            let sig_array: JByteArray = sig_obj.into();
            let result = env.convert_byte_array(sig_array).map_err(|e| {
                KeyringError::HardwareNotAvailable {
                    reason: format!("Byte array conversion failed: {}", e),
                }
            })?;

            info!(alias = %self.alias, sig_len = result.len(), "Signature created successfully");
            Ok(result)
        })
    }

    #[cfg(target_os = "android")]
    async fn jni_get_public_key(&self) -> Result<Vec<u8>, KeyringError> {
        info!(alias = %self.alias, "jni_get_public_key called");

        with_java(|env| {
            let keystore = Self::get_keystore(env)?;

            let alias_str =
                env.new_string(&self.alias)
                    .map_err(|e| KeyringError::HardwareNotAvailable {
                        reason: format!("JNI string creation failed: {}", e),
                    })?;

            let cert = env
                .call_method(
                    &keystore,
                    "getCertificate",
                    "(Ljava/lang/String;)Ljava/security/cert/Certificate;",
                    &[JValue::Object(&alias_str.into())],
                )
                .map_err(|e| {
                    error!(alias = %self.alias, "getCertificate failed: {}", e);
                    KeyringError::HardwareNotAvailable {
                        reason: format!("getCertificate failed: {}", e),
                    }
                })?;

            let cert = cert.l().map_err(|e| KeyringError::HardwareNotAvailable {
                reason: format!("Certificate conversion failed: {}", e),
            })?;

            if cert.is_null() {
                error!(alias = %self.alias, "Certificate not found");
                return Err(KeyringError::HardwareNotAvailable {
                    reason: format!("Certificate for '{}' not found", self.alias),
                });
            }

            let public_key = env
                .call_method(&cert, "getPublicKey", "()Ljava/security/PublicKey;", &[])
                .map_err(|e| KeyringError::HardwareNotAvailable {
                    reason: format!("getPublicKey failed: {}", e),
                })?;

            let public_key = public_key
                .l()
                .map_err(|e| KeyringError::HardwareNotAvailable {
                    reason: format!("PublicKey conversion failed: {}", e),
                })?;

            let encoded = env
                .call_method(&public_key, "getEncoded", "()[B", &[])
                .map_err(|e| KeyringError::HardwareNotAvailable {
                    reason: format!("getEncoded failed: {}", e),
                })?;

            let encoded_obj = encoded
                .l()
                .map_err(|e| KeyringError::HardwareNotAvailable {
                    reason: format!("Encoded conversion failed: {}", e),
                })?;

            let encoded_array: JByteArray = encoded_obj.into();
            let result = env.convert_byte_array(encoded_array).map_err(|e| {
                KeyringError::HardwareNotAvailable {
                    reason: format!("Byte array conversion failed: {}", e),
                }
            })?;

            info!(alias = %self.alias, key_len = result.len(), "Public key retrieved");
            Ok(result)
        })
    }

    #[cfg(target_os = "android")]
    async fn jni_generate_key(&self, config: &KeyGenConfig) -> Result<(), KeyringError> {
        info!(
            alias = %self.alias,
            config = ?config,
            "jni_generate_key called"
        );

        with_java(|env| {
            // Create KeyPairGenerator for EC
            let algo_str =
                env.new_string("EC")
                    .map_err(|e| KeyringError::HardwareNotAvailable {
                        reason: format!("JNI string creation failed: {}", e),
                    })?;

            let provider_str = env.new_string("AndroidKeyStore").map_err(|e| {
                KeyringError::HardwareNotAvailable {
                    reason: format!("JNI string creation failed: {}", e),
                }
            })?;

            let kpg_class = env
                .find_class("java/security/KeyPairGenerator")
                .map_err(|e| KeyringError::HardwareNotAvailable {
                    reason: format!("KeyPairGenerator class not found: {}", e),
                })?;

            let key_pair_gen = env
                .call_static_method(
                    kpg_class,
                    "getInstance",
                    "(Ljava/lang/String;Ljava/lang/String;)Ljava/security/KeyPairGenerator;",
                    &[
                        JValue::Object(&algo_str.into()),
                        JValue::Object(&provider_str.into()),
                    ],
                )
                .map_err(|e| KeyringError::HardwareNotAvailable {
                    reason: format!("KeyPairGenerator.getInstance failed: {}", e),
                })?;

            let key_pair_gen =
                key_pair_gen
                    .l()
                    .map_err(|e| KeyringError::HardwareNotAvailable {
                        reason: format!("KeyPairGenerator conversion failed: {}", e),
                    })?;

            // Build KeyGenParameterSpec
            let alias_str =
                env.new_string(&self.alias)
                    .map_err(|e| KeyringError::HardwareNotAvailable {
                        reason: format!("JNI string creation failed: {}", e),
                    })?;

            // PURPOSE_SIGN = 4
            let purposes = 4i32;

            let builder_class = env
                .find_class("android/security/keystore/KeyGenParameterSpec$Builder")
                .map_err(|e| KeyringError::HardwareNotAvailable {
                    reason: format!("KeyGenParameterSpec.Builder class not found: {}", e),
                })?;

            let builder = env
                .new_object(
                    builder_class,
                    "(Ljava/lang/String;I)V",
                    &[JValue::Object(&alias_str.into()), JValue::Int(purposes)],
                )
                .map_err(|e| KeyringError::HardwareNotAvailable {
                    reason: format!("Builder construction failed: {}", e),
                })?;

            // Set key size to 256 (P-256)
            env.call_method(
                &builder,
                "setKeySize",
                "(I)Landroid/security/keystore/KeyGenParameterSpec$Builder;",
                &[JValue::Int(256)],
            )
            .map_err(|e| KeyringError::HardwareNotAvailable {
                reason: format!("setKeySize failed: {}", e),
            })?;

            // Set digests - need to create array separately to avoid borrow issues
            let sha256_str =
                env.new_string("SHA-256")
                    .map_err(|e| KeyringError::HardwareNotAvailable {
                        reason: format!("String creation failed: {}", e),
                    })?;

            let string_class = env.find_class("java/lang/String").map_err(|e| {
                KeyringError::HardwareNotAvailable {
                    reason: format!("String class not found: {}", e),
                }
            })?;

            let digests_array =
                env.new_object_array(1, string_class, &sha256_str)
                    .map_err(|e| KeyringError::HardwareNotAvailable {
                        reason: format!("Digests array creation failed: {}", e),
                    })?;

            env.call_method(
                &builder,
                "setDigests",
                "([Ljava/lang/String;)Landroid/security/keystore/KeyGenParameterSpec$Builder;",
                &[JValue::Object(&digests_array)],
            )
            .map_err(|e| KeyringError::HardwareNotAvailable {
                reason: format!("setDigests failed: {}", e),
            })?;

            // Set StrongBox if requested
            if self.use_strongbox {
                ask_for_strongbox(env, &builder);
            }

            // Build the spec
            let spec = env
                .call_method(
                    &builder,
                    "build",
                    "()Landroid/security/keystore/KeyGenParameterSpec;",
                    &[],
                )
                .map_err(|e| KeyringError::HardwareNotAvailable {
                    reason: format!("build failed: {}", e),
                })?;

            let spec = spec.l().map_err(|e| KeyringError::HardwareNotAvailable {
                reason: format!("Spec conversion failed: {}", e),
            })?;

            // Initialize generator
            env.call_method(
                &key_pair_gen,
                "initialize",
                "(Ljava/security/spec/AlgorithmParameterSpec;)V",
                &[JValue::Object(&spec)],
            )
            .map_err(|e| KeyringError::HardwareNotAvailable {
                reason: format!("initialize failed: {}", e),
            })?;

            // Generate key pair
            env.call_method(
                &key_pair_gen,
                "generateKeyPair",
                "()Ljava/security/KeyPair;",
                &[],
            )
            .map_err(|e| {
                error!(alias = %self.alias, "generateKeyPair failed: {}", e);
                KeyringError::HardwareNotAvailable {
                    reason: format!("generateKeyPair failed: {}", e),
                }
            })?;

            info!(alias = %self.alias, "Key generated successfully in Android Keystore");
            Ok(())
        })
    }

    #[cfg(target_os = "android")]
    async fn jni_key_exists(&self, alias: &str) -> Result<bool, KeyringError> {
        debug!(alias = %alias, "jni_key_exists called");

        with_java(|env| {
            let keystore = Self::get_keystore(env)?;

            let alias_str =
                env.new_string(alias)
                    .map_err(|e| KeyringError::HardwareNotAvailable {
                        reason: format!("JNI string creation failed: {}", e),
                    })?;

            let exists = env
                .call_method(
                    &keystore,
                    "containsAlias",
                    "(Ljava/lang/String;)Z",
                    &[JValue::Object(&alias_str.into())],
                )
                .map_err(|e| KeyringError::HardwareNotAvailable {
                    reason: format!("containsAlias failed: {}", e),
                })?;

            let result = exists.z().map_err(|e| KeyringError::HardwareNotAvailable {
                reason: format!("Boolean conversion failed: {}", e),
            })?;

            debug!(alias = %alias, exists = result, "Key existence check complete");
            Ok(result)
        })
    }

    #[cfg(target_os = "android")]
    async fn jni_delete_key(&self, alias: &str) -> Result<(), KeyringError> {
        info!(alias = %alias, "jni_delete_key called");

        with_java(|env| {
            let keystore = Self::get_keystore(env)?;

            let alias_str =
                env.new_string(alias)
                    .map_err(|e| KeyringError::HardwareNotAvailable {
                        reason: format!("JNI string creation failed: {}", e),
                    })?;

            env.call_method(
                &keystore,
                "deleteEntry",
                "(Ljava/lang/String;)V",
                &[JValue::Object(&alias_str.into())],
            )
            .map_err(|e| {
                error!(alias = %alias, "deleteEntry failed: {}", e);
                KeyringError::HardwareNotAvailable {
                    reason: format!("deleteEntry failed: {}", e),
                }
            })?;

            info!(alias = %alias, "Key deleted from Android Keystore");
            Ok(())
        })
    }
}

#[async_trait]
impl HardwareSigner for AndroidKeystoreSigner {
    fn algorithm(&self) -> ClassicalAlgorithm {
        ClassicalAlgorithm::EcdsaP256
    }

    fn hardware_type(&self) -> HardwareType {
        if self.use_strongbox {
            HardwareType::AndroidStrongbox
        } else {
            HardwareType::AndroidKeystore
        }
    }

    async fn public_key(&self) -> Result<Vec<u8>, KeyringError> {
        debug!(alias = %self.alias, "public_key() called");

        #[cfg(target_os = "android")]
        {
            if let Some(ref pk) = self.public_key {
                debug!(alias = %self.alias, "returning cached public key");
                return Ok(pk.clone());
            }
            self.jni_get_public_key().await
        }

        #[cfg(not(target_os = "android"))]
        {
            error!(alias = %self.alias, "public_key: not on Android platform");
            Err(KeyringError::NoPlatformSupport)
        }
    }

    async fn sign(&self, data: &[u8]) -> Result<Vec<u8>, KeyringError> {
        debug!(alias = %self.alias, data_len = data.len(), "sign() called");

        #[cfg(target_os = "android")]
        {
            self.jni_sign(data).await
        }

        #[cfg(not(target_os = "android"))]
        {
            let _ = data;
            error!(alias = %self.alias, "sign: not on Android platform");
            Err(KeyringError::NoPlatformSupport)
        }
    }

    async fn attestation(&self) -> Result<PlatformAttestation, KeyringError> {
        info!(alias = %self.alias, "attestation() called");

        #[cfg(target_os = "android")]
        {
            let attestation_chain = match self.get_attestation_chain().await {
                Ok(chain) => chain,
                Err(e) => {
                    warn!(alias = %self.alias, error = %e, "Could not get attestation chain");
                    vec![]
                },
            };

            let play_integrity_token = match self.get_play_integrity_token().await {
                Ok(token) => Some(token),
                Err(e) => {
                    debug!(alias = %self.alias, error = %e, "Play Integrity token not available");
                    None
                },
            };

            info!(
                alias = %self.alias,
                chain_len = attestation_chain.len(),
                has_play_integrity = play_integrity_token.is_some(),
                strongbox = self.use_strongbox,
                "Returning Android attestation"
            );

            Ok(PlatformAttestation::Android(AndroidAttestation {
                key_attestation_chain: attestation_chain,
                play_integrity_token,
                strongbox_backed: self.use_strongbox,
            }))
        }

        #[cfg(not(target_os = "android"))]
        {
            error!(alias = %self.alias, "attestation: not on Android platform");
            Err(KeyringError::NoPlatformSupport)
        }
    }

    async fn generate_key(&self, config: &KeyGenConfig) -> Result<(), KeyringError> {
        info!(alias = %self.alias, "generate_key() called");

        #[cfg(target_os = "android")]
        {
            self.jni_generate_key(config).await
        }

        #[cfg(not(target_os = "android"))]
        {
            let _ = config;
            error!(alias = %self.alias, "generate_key: not on Android platform");
            Err(KeyringError::NoPlatformSupport)
        }
    }

    async fn key_exists(&self, alias: &str) -> Result<bool, KeyringError> {
        debug!(alias = %alias, "key_exists() called");

        #[cfg(target_os = "android")]
        {
            self.jni_key_exists(alias).await
        }

        #[cfg(not(target_os = "android"))]
        {
            let _ = alias;
            error!("key_exists: not on Android platform");
            Err(KeyringError::NoPlatformSupport)
        }
    }

    async fn delete_key(&self, alias: &str) -> Result<(), KeyringError> {
        info!(alias = %alias, "delete_key() called");

        #[cfg(target_os = "android")]
        {
            self.jni_delete_key(alias).await
        }

        #[cfg(not(target_os = "android"))]
        {
            let _ = alias;
            error!("delete_key: not on Android platform");
            Err(KeyringError::NoPlatformSupport)
        }
    }

    fn current_alias(&self) -> &str {
        &self.alias
    }

    fn storage_descriptor(&self) -> StorageDescriptor {
        // The signing key lives entirely inside the Android Keystore
        // (TEE-backed for `AndroidKeystore`, dedicated SE for
        // `AndroidStrongbox`). There is no caller-visible file: the
        // Keystore exposes its keys by alias, not as on-disk artifacts.
        //
        // Note: this is the bare AndroidKeystoreSigner (ECDSA P-256
        // directly in the Keystore). The hybrid AES-wrapped Ed25519
        // pattern (AndroidKeystoreEd25519Signer below) is a different
        // story — it persists an encrypted blob on disk that's useless
        // without the Keystore-resident AES key. If that signer ever
        // implements HardwareSigner, its descriptor must report the
        // wrapped-blob path as `blob_path`.
        let hardware_type = if self.use_strongbox {
            HardwareType::AndroidStrongbox
        } else {
            HardwareType::AndroidKeystore
        };
        StorageDescriptor::Hardware {
            hardware_type,
            blob_path: None,
        }
    }
}

// ============================================================================
// Hardware-Wrapped Ed25519 Signer
// ============================================================================
//
// Android Keystore doesn't support Ed25519 directly, so we use a hybrid approach:
// 1. Generate an AES-256-GCM key in Android Keystore (hardware-backed)
// 2. Use that AES key to encrypt the Ed25519 private key
// 3. Store the encrypted Ed25519 key on disk
//
// This provides hardware-backed protection for Ed25519 keys.

/// Hardware-wrapped Ed25519 signer for Android.
///
/// Uses an AES-256-GCM key stored in Android Keystore to protect the Ed25519
/// private key. The Ed25519 key is encrypted and stored on disk, but can only
/// be decrypted using the hardware-backed AES key.
pub struct HardwareWrappedEd25519Signer {
    /// Alias for the AES wrapper key in Android Keystore
    wrapper_key_alias: String,
    /// Path to the encrypted Ed25519 key file
    encrypted_key_path: std::path::PathBuf,
    /// Cached Ed25519 signing key (decrypted in memory when needed)
    #[cfg(target_os = "android")]
    cached_signing_key: std::sync::Mutex<Option<ed25519_dalek::SigningKey>>,
    /// Whether StrongBox is used for the wrapper key
    use_strongbox: bool,
}

/// Format of encrypted Ed25519 key on disk:
/// [12 bytes nonce][encrypted_key + 16 byte GCM tag]
const AES_GCM_NONCE_SIZE: usize = 12;
const AES_GCM_TAG_SIZE: usize = 16;
const ED25519_PRIVATE_KEY_SIZE: usize = 32;

impl HardwareWrappedEd25519Signer {
    /// Create a new hardware-wrapped Ed25519 signer.
    ///
    /// # Arguments
    /// * `alias` - Base alias for keys (wrapper key will be `{alias}_aes_wrapper`)
    /// * `key_dir` - Directory to store the encrypted Ed25519 key
    /// * `prefer_strongbox` - Whether to prefer StrongBox for the AES wrapper key
    pub fn new(
        alias: impl Into<String>,
        key_dir: impl Into<std::path::PathBuf>,
        prefer_strongbox: bool,
    ) -> Result<Self, KeyringError> {
        let alias = alias.into();
        let key_dir = key_dir.into();
        let wrapper_key_alias = format!("{}_aes_wrapper", alias);
        let encrypted_key_path = key_dir.join(format!("{}.ed25519.enc", alias));

        info!(
            alias = %alias,
            wrapper_alias = %wrapper_key_alias,
            key_path = ?encrypted_key_path,
            key_dir = ?key_dir,
            prefer_strongbox = prefer_strongbox,
            ciris_data_dir = ?std::env::var("CIRIS_DATA_DIR").ok(),
            "VERIFY HardwareWrappedEd25519Signer::new - initializing hardware wrapper"
        );

        // Ensure key directory exists
        if let Some(parent) = encrypted_key_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                error!("Failed to create key directory: {}", e);
                KeyringError::StorageFailed {
                    reason: format!("Failed to create key directory: {}", e),
                }
            })?;
        }

        Ok(Self {
            wrapper_key_alias,
            encrypted_key_path,
            #[cfg(target_os = "android")]
            cached_signing_key: std::sync::Mutex::new(None),
            use_strongbox: prefer_strongbox,
        })
    }

    /// Whether an encrypted key is here, whether or not it opens now.
    ///
    /// This looks at the file and asks no Keystore: where the Keystore cannot
    /// be asked (no JavaVM), a key that is here is still reported as here, and
    /// nothing is deleted. [`Self::key_accessible`] opens it.
    pub async fn key_exists(&self) -> Result<bool, KeyringError> {
        #[cfg(target_os = "android")]
        {
            Ok(self.encrypted_key_path.exists())
        }

        #[cfg(not(target_os = "android"))]
        {
            Err(KeyringError::NoPlatformSupport)
        }
    }

    /// Whether the key is here and opens now.
    pub async fn key_accessible(&self) -> bool {
        match self.public_key().await {
            Ok(_) => true,
            Err(e) => {
                warn!(
                    wrapper_alias = %self.wrapper_key_alias,
                    error = %e,
                    "key_accessible check failed"
                );
                false
            },
        }
    }

    /// Make a new Ed25519 key and keep it encrypted under a Keystore key.
    ///
    /// # Errors
    /// [`KeyringError::KeyAlreadyExists`] where a key is here.
    pub async fn generate_key(&self) -> Result<(), KeyringError> {
        #[cfg(target_os = "android")]
        {
            if self.encrypted_key_path.exists() {
                return Err(KeyringError::KeyAlreadyExists {
                    alias: self.wrapper_key_alias.clone(),
                });
            }
            let mut seed = crate::agent_key::Seed::new([0u8; ED25519_PRIVATE_KEY_SIZE]);
            crate::mint_key_material(&mut seed[..], "an Ed25519 key")?;
            self.import_key(&seed[..]).await
        }

        #[cfg(not(target_os = "android"))]
        {
            Err(KeyringError::NoPlatformSupport)
        }
    }

    /// Keep `key_bytes` (a 32-byte seed) encrypted under a Keystore key.
    ///
    /// The key is encrypted and opened again before its file takes the place
    /// of an earlier one. After an error the earlier file is as it was.
    pub async fn import_key(&self, key_bytes: &[u8]) -> Result<(), KeyringError> {
        #[cfg(target_os = "android")]
        {
            let seed = <[u8; ED25519_PRIVATE_KEY_SIZE]>::try_from(key_bytes).map_err(|_| {
                KeyringError::InvalidKey {
                    reason: format!(
                        "Ed25519 key must be {} bytes, got {}",
                        ED25519_PRIVATE_KEY_SIZE,
                        key_bytes.len()
                    ),
                }
            })?;
            let seed = crate::agent_key::Seed::new(seed);

            if !self.jni_aes_key_exists().await? {
                info!(
                    wrapper_alias = %self.wrapper_key_alias,
                    "Creating new AES wrapper key for import"
                );
                self.jni_generate_aes_wrapper_key().await?;
            }

            let encrypted = self.jni_aes_encrypt(&seed[..]).await?;
            let opened = zeroize::Zeroizing::new(self.jni_aes_decrypt(&encrypted).await?);
            if opened[..] != seed[..] {
                return Err(KeyringError::HardwareError {
                    reason: "the encrypted key reads back as another key".into(),
                });
            }

            // A temporary file and a rename: the earlier key or the new one.
            crate::storage::durable::write_private(&self.encrypted_key_path, &encrypted).map_err(
                |e| KeyringError::StorageFailed {
                    reason: format!("Failed to write encrypted key: {}", e),
                },
            )?;

            *self.cached_signing_key.lock().unwrap() =
                Some(ed25519_dalek::SigningKey::from_bytes(&seed));

            info!(
                wrapper_alias = %self.wrapper_key_alias,
                encrypted_key_path = ?self.encrypted_key_path,
                encrypted_size = encrypted.len(),
                "Hardware-wrapped Ed25519 key kept"
            );
            Ok(())
        }

        #[cfg(not(target_os = "android"))]
        {
            let _ = key_bytes;
            Err(KeyringError::NoPlatformSupport)
        }
    }

    /// Get the Ed25519 public key.
    pub async fn public_key(&self) -> Result<Vec<u8>, KeyringError> {
        #[cfg(target_os = "android")]
        {
            let signing_key = self.get_or_load_signing_key().await?;
            let verifying_key = signing_key.verifying_key();
            Ok(verifying_key.to_bytes().to_vec())
        }

        #[cfg(not(target_os = "android"))]
        {
            Err(KeyringError::NoPlatformSupport)
        }
    }

    /// Sign data with the Ed25519 key.
    pub async fn sign(&self, data: &[u8]) -> Result<Vec<u8>, KeyringError> {
        #[cfg(target_os = "android")]
        {
            use ed25519_dalek::Signer;
            let signing_key = self.get_or_load_signing_key().await?;
            let signature = signing_key.sign(data);
            Ok(signature.to_bytes().to_vec())
        }

        #[cfg(not(target_os = "android"))]
        {
            let _ = data;
            Err(KeyringError::NoPlatformSupport)
        }
    }

    /// Delete the Ed25519 key (both wrapper key and encrypted file).
    pub async fn delete_key(&self) -> Result<(), KeyringError> {
        info!(
            wrapper_alias = %self.wrapper_key_alias,
            "Deleting hardware-wrapped Ed25519 key"
        );

        #[cfg(target_os = "android")]
        {
            // Clear cached key
            {
                let mut cache = self.cached_signing_key.lock().unwrap();
                *cache = None;
            }

            // Delete encrypted key file
            if self.encrypted_key_path.exists() {
                std::fs::remove_file(&self.encrypted_key_path).map_err(|e| {
                    warn!("Failed to delete encrypted key file: {}", e);
                    KeyringError::StorageFailed {
                        reason: format!("Failed to delete encrypted key file: {}", e),
                    }
                })?;
            }

            // Delete AES wrapper key from Keystore
            self.jni_delete_aes_wrapper_key().await?;

            info!(
                wrapper_alias = %self.wrapper_key_alias,
                "Hardware-wrapped Ed25519 key deleted"
            );

            Ok(())
        }

        #[cfg(not(target_os = "android"))]
        {
            Err(KeyringError::NoPlatformSupport)
        }
    }

    /// The key, from this process's copy or from its file.
    #[cfg(target_os = "android")]
    async fn get_or_load_signing_key(&self) -> Result<ed25519_dalek::SigningKey, KeyringError> {
        if let Some(key) = &*self.cached_signing_key.lock().unwrap() {
            return Ok(key.clone());
        }
        let seed = self.open_key_file().await?;
        let key = ed25519_dalek::SigningKey::from_bytes(&seed);
        *self.cached_signing_key.lock().unwrap() = Some(key.clone());
        Ok(key)
    }

    /// Decrypt the key file as it is now.
    ///
    /// An error changes nothing. A file that does not decrypt is kept: the
    /// Keystore may answer later, and only the person can say that the key is
    /// to be given up.
    #[cfg(target_os = "android")]
    async fn open_key_file(&self) -> Result<crate::agent_key::Seed, KeyringError> {
        let encrypted =
            std::fs::read(&self.encrypted_key_path).map_err(|e| KeyringError::StorageFailed {
                reason: format!("Failed to read encrypted key: {}", e),
            })?;
        let opened = zeroize::Zeroizing::new(self.jni_aes_decrypt(&encrypted).await?);
        <[u8; ED25519_PRIVATE_KEY_SIZE]>::try_from(opened.as_slice())
            .map(crate::agent_key::Seed::new)
            .map_err(|_| KeyringError::StorageFailed {
                reason: format!(
                    "Invalid decrypted key size: expected {}, got {}",
                    ED25519_PRIVATE_KEY_SIZE,
                    opened.len()
                ),
            })
    }

    // ========================================================================
    // JNI Methods for AES-256-GCM operations
    // ========================================================================

    #[cfg(target_os = "android")]
    async fn jni_aes_key_exists(&self) -> Result<bool, KeyringError> {
        with_java(|env| {
            let keystore = AndroidKeystoreSigner::get_keystore(env)?;

            let alias_str = env.new_string(&self.wrapper_key_alias).map_err(|e| {
                KeyringError::HardwareNotAvailable {
                    reason: format!("JNI string creation failed: {}", e),
                }
            })?;

            let exists = env
                .call_method(
                    &keystore,
                    "containsAlias",
                    "(Ljava/lang/String;)Z",
                    &[JValue::Object(&alias_str.into())],
                )
                .map_err(|e| KeyringError::HardwareNotAvailable {
                    reason: format!("containsAlias failed: {}", e),
                })?;

            exists.z().map_err(|e| KeyringError::HardwareNotAvailable {
                reason: format!("Boolean conversion failed: {}", e),
            })
        })
    }

    #[cfg(target_os = "android")]
    async fn jni_generate_aes_wrapper_key(&self) -> Result<(), KeyringError> {
        info!(
            wrapper_alias = %self.wrapper_key_alias,
            strongbox = self.use_strongbox,
            "Generating AES-256-GCM wrapper key in Android Keystore"
        );

        with_java(|env| {
            // Create KeyGenerator for AES
            let algo_str =
                env.new_string("AES")
                    .map_err(|e| KeyringError::HardwareNotAvailable {
                        reason: format!("JNI string creation failed: {}", e),
                    })?;

            let provider_str = env.new_string("AndroidKeyStore").map_err(|e| {
                KeyringError::HardwareNotAvailable {
                    reason: format!("JNI string creation failed: {}", e),
                }
            })?;

            let kg_class = env.find_class("javax/crypto/KeyGenerator").map_err(|e| {
                KeyringError::HardwareNotAvailable {
                    reason: format!("KeyGenerator class not found: {}", e),
                }
            })?;

            let key_gen = env
                .call_static_method(
                    kg_class,
                    "getInstance",
                    "(Ljava/lang/String;Ljava/lang/String;)Ljavax/crypto/KeyGenerator;",
                    &[
                        JValue::Object(&algo_str.into()),
                        JValue::Object(&provider_str.into()),
                    ],
                )
                .map_err(|e| KeyringError::HardwareNotAvailable {
                    reason: format!("KeyGenerator.getInstance failed: {}", e),
                })?;

            let key_gen = key_gen
                .l()
                .map_err(|e| KeyringError::HardwareNotAvailable {
                    reason: format!("KeyGenerator conversion failed: {}", e),
                })?;

            // Build KeyGenParameterSpec
            // PURPOSE_ENCRYPT | PURPOSE_DECRYPT = 1 | 2 = 3
            let purposes = 3i32;

            let alias_str = env.new_string(&self.wrapper_key_alias).map_err(|e| {
                KeyringError::HardwareNotAvailable {
                    reason: format!("JNI string creation failed: {}", e),
                }
            })?;

            let builder_class = env
                .find_class("android/security/keystore/KeyGenParameterSpec$Builder")
                .map_err(|e| KeyringError::HardwareNotAvailable {
                    reason: format!("KeyGenParameterSpec.Builder class not found: {}", e),
                })?;

            let builder = env
                .new_object(
                    builder_class,
                    "(Ljava/lang/String;I)V",
                    &[JValue::Object(&alias_str.into()), JValue::Int(purposes)],
                )
                .map_err(|e| KeyringError::HardwareNotAvailable {
                    reason: format!("Builder construction failed: {}", e),
                })?;

            // Set key size to 256 bits
            env.call_method(
                &builder,
                "setKeySize",
                "(I)Landroid/security/keystore/KeyGenParameterSpec$Builder;",
                &[JValue::Int(256)],
            )
            .map_err(|e| KeyringError::HardwareNotAvailable {
                reason: format!("setKeySize failed: {}", e),
            })?;

            // Set block modes - GCM
            let gcm_str =
                env.new_string("GCM")
                    .map_err(|e| KeyringError::HardwareNotAvailable {
                        reason: format!("String creation failed: {}", e),
                    })?;

            let string_class = env.find_class("java/lang/String").map_err(|e| {
                KeyringError::HardwareNotAvailable {
                    reason: format!("String class not found: {}", e),
                }
            })?;

            let block_modes_array =
                env.new_object_array(1, string_class, &gcm_str)
                    .map_err(|e| KeyringError::HardwareNotAvailable {
                        reason: format!("Block modes array creation failed: {}", e),
                    })?;

            env.call_method(
                &builder,
                "setBlockModes",
                "([Ljava/lang/String;)Landroid/security/keystore/KeyGenParameterSpec$Builder;",
                &[JValue::Object(&block_modes_array)],
            )
            .map_err(|e| KeyringError::HardwareNotAvailable {
                reason: format!("setBlockModes failed: {}", e),
            })?;

            // Set encryption paddings - NONE for GCM
            let none_str =
                env.new_string("NoPadding")
                    .map_err(|e| KeyringError::HardwareNotAvailable {
                        reason: format!("String creation failed: {}", e),
                    })?;

            // Need to find String class again since previous was moved
            let string_class2 = env.find_class("java/lang/String").map_err(|e| {
                KeyringError::HardwareNotAvailable {
                    reason: format!("String class not found: {}", e),
                }
            })?;

            let paddings_array =
                env.new_object_array(1, string_class2, &none_str)
                    .map_err(|e| KeyringError::HardwareNotAvailable {
                        reason: format!("Paddings array creation failed: {}", e),
                    })?;

            env.call_method(
                &builder,
                "setEncryptionPaddings",
                "([Ljava/lang/String;)Landroid/security/keystore/KeyGenParameterSpec$Builder;",
                &[JValue::Object(&paddings_array)],
            )
            .map_err(|e| KeyringError::HardwareNotAvailable {
                reason: format!("setEncryptionPaddings failed: {}", e),
            })?;

            // Set StrongBox if requested
            if self.use_strongbox {
                ask_for_strongbox(env, &builder);
            }

            // Build the spec
            let spec = env
                .call_method(
                    &builder,
                    "build",
                    "()Landroid/security/keystore/KeyGenParameterSpec;",
                    &[],
                )
                .map_err(|e| KeyringError::HardwareNotAvailable {
                    reason: format!("build failed: {}", e),
                })?;

            let spec = spec.l().map_err(|e| KeyringError::HardwareNotAvailable {
                reason: format!("Spec conversion failed: {}", e),
            })?;

            // Initialize and generate key
            env.call_method(
                &key_gen,
                "init",
                "(Ljava/security/spec/AlgorithmParameterSpec;)V",
                &[JValue::Object(&spec)],
            )
            .map_err(|e| KeyringError::HardwareNotAvailable {
                reason: format!("init failed: {}", e),
            })?;

            env.call_method(&key_gen, "generateKey", "()Ljavax/crypto/SecretKey;", &[])
                .map_err(|e| {
                    error!(alias = %self.wrapper_key_alias, "generateKey failed: {}", e);
                    KeyringError::HardwareNotAvailable {
                        reason: format!("generateKey failed: {}", e),
                    }
                })?;

            info!(
                wrapper_alias = %self.wrapper_key_alias,
                "AES-256-GCM wrapper key generated in Android Keystore"
            );

            Ok(())
        })
    }

    #[cfg(target_os = "android")]
    async fn jni_aes_encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, KeyringError> {
        debug!(
            wrapper_alias = %self.wrapper_key_alias,
            plaintext_len = plaintext.len(),
            "AES-GCM encrypting"
        );

        with_java(|env| {
            // Get the AES key from Keystore
            let keystore = AndroidKeystoreSigner::get_keystore(env)?;

            let alias_str = env.new_string(&self.wrapper_key_alias).map_err(|e| {
                KeyringError::HardwareNotAvailable {
                    reason: format!("JNI string creation failed: {}", e),
                }
            })?;

            let entry = env
            .call_method(
                &keystore,
                "getEntry",
                "(Ljava/lang/String;Ljava/security/KeyStore$ProtectionParameter;)Ljava/security/KeyStore$Entry;",
                &[JValue::Object(&alias_str.into()), JValue::Object(&JObject::null())],
            )
            .map_err(|e| KeyringError::HardwareNotAvailable {
                reason: format!("getEntry failed: {}", e),
            })?;

            let entry = entry.l().map_err(|e| KeyringError::HardwareNotAvailable {
                reason: format!("Entry conversion failed: {}", e),
            })?;

            if entry.is_null() {
                return Err(KeyringError::HardwareNotAvailable {
                    reason: format!("AES wrapper key '{}' not found", self.wrapper_key_alias),
                });
            }

            let secret_key = env
                .call_method(&entry, "getSecretKey", "()Ljavax/crypto/SecretKey;", &[])
                .map_err(|e| KeyringError::HardwareNotAvailable {
                    reason: format!("getSecretKey failed: {}", e),
                })?;

            let secret_key = secret_key
                .l()
                .map_err(|e| KeyringError::HardwareNotAvailable {
                    reason: format!("SecretKey conversion failed: {}", e),
                })?;

            // Create Cipher instance
            let transformation = env.new_string("AES/GCM/NoPadding").map_err(|e| {
                KeyringError::HardwareNotAvailable {
                    reason: format!("String creation failed: {}", e),
                }
            })?;

            let cipher_class = env.find_class("javax/crypto/Cipher").map_err(|e| {
                KeyringError::HardwareNotAvailable {
                    reason: format!("Cipher class not found: {}", e),
                }
            })?;

            let cipher = env
                .call_static_method(
                    cipher_class,
                    "getInstance",
                    "(Ljava/lang/String;)Ljavax/crypto/Cipher;",
                    &[JValue::Object(&transformation.into())],
                )
                .map_err(|e| KeyringError::HardwareNotAvailable {
                    reason: format!("Cipher.getInstance failed: {}", e),
                })?;

            let cipher = cipher.l().map_err(|e| KeyringError::HardwareNotAvailable {
                reason: format!("Cipher conversion failed: {}", e),
            })?;

            // Init cipher for encryption (ENCRYPT_MODE = 1)
            env.call_method(
                &cipher,
                "init",
                "(ILjava/security/Key;)V",
                &[JValue::Int(1), JValue::Object(&secret_key)],
            )
            .map_err(|e| KeyringError::HardwareNotAvailable {
                reason: format!("Cipher.init failed: {}", e),
            })?;

            // Get the IV (nonce) that was automatically generated
            let iv = env
                .call_method(&cipher, "getIV", "()[B", &[])
                .map_err(|e| KeyringError::HardwareNotAvailable {
                    reason: format!("getIV failed: {}", e),
                })?;

            let iv_obj = iv.l().map_err(|e| KeyringError::HardwareNotAvailable {
                reason: format!("IV conversion failed: {}", e),
            })?;

            let iv_array: JByteArray = iv_obj.into();
            let iv_bytes = env.convert_byte_array(iv_array).map_err(|e| {
                KeyringError::HardwareNotAvailable {
                    reason: format!("IV byte array conversion failed: {}", e),
                }
            })?;

            // Encrypt the plaintext
            let plaintext_array = env.byte_array_from_slice(plaintext).map_err(|e| {
                KeyringError::HardwareNotAvailable {
                    reason: format!("Failed to create plaintext array: {}", e),
                }
            })?;

            let ciphertext = env.call_method(
                &cipher,
                "doFinal",
                "([B)[B",
                &[JValue::Object(&plaintext_array)],
            );
            wipe_java_bytes(env, &plaintext_array);
            let ciphertext = ciphertext.map_err(|e| KeyringError::HardwareNotAvailable {
                reason: format!("doFinal failed: {}", e),
            })?;

            let ciphertext_obj =
                ciphertext
                    .l()
                    .map_err(|e| KeyringError::HardwareNotAvailable {
                        reason: format!("Ciphertext conversion failed: {}", e),
                    })?;

            let ciphertext_array: JByteArray = ciphertext_obj.into();
            let ciphertext_bytes = env.convert_byte_array(ciphertext_array).map_err(|e| {
                KeyringError::HardwareNotAvailable {
                    reason: format!("Ciphertext byte array conversion failed: {}", e),
                }
            })?;

            // Combine IV + ciphertext
            let mut result = Vec::with_capacity(iv_bytes.len() + ciphertext_bytes.len());
            result.extend_from_slice(&iv_bytes);
            result.extend_from_slice(&ciphertext_bytes);

            debug!(
                wrapper_alias = %self.wrapper_key_alias,
                iv_len = iv_bytes.len(),
                ciphertext_len = ciphertext_bytes.len(),
                total_len = result.len(),
                "AES-GCM encryption complete"
            );

            Ok(result)
        })
    }

    #[cfg(target_os = "android")]
    async fn jni_aes_decrypt(&self, encrypted: &[u8]) -> Result<Vec<u8>, KeyringError> {
        debug!(
            wrapper_alias = %self.wrapper_key_alias,
            encrypted_len = encrypted.len(),
            "AES-GCM decrypting"
        );

        if encrypted.len() < AES_GCM_NONCE_SIZE + AES_GCM_TAG_SIZE {
            return Err(KeyringError::StorageFailed {
                reason: format!(
                    "Encrypted data too short: {} bytes (min {})",
                    encrypted.len(),
                    AES_GCM_NONCE_SIZE + AES_GCM_TAG_SIZE
                ),
            });
        }

        with_java(|env| {
            // Split IV and ciphertext
            let (iv_bytes, ciphertext_bytes) = encrypted.split_at(AES_GCM_NONCE_SIZE);

            // Get the AES key from Keystore
            let keystore = AndroidKeystoreSigner::get_keystore(env)?;

            let alias_str = env.new_string(&self.wrapper_key_alias).map_err(|e| {
                KeyringError::HardwareNotAvailable {
                    reason: format!("JNI string creation failed: {}", e),
                }
            })?;

            let entry = env
            .call_method(
                &keystore,
                "getEntry",
                "(Ljava/lang/String;Ljava/security/KeyStore$ProtectionParameter;)Ljava/security/KeyStore$Entry;",
                &[JValue::Object(&alias_str.into()), JValue::Object(&JObject::null())],
            )
            .map_err(|e| KeyringError::HardwareNotAvailable {
                reason: format!("getEntry failed: {}", e),
            })?;

            let entry = entry.l().map_err(|e| KeyringError::HardwareNotAvailable {
                reason: format!("Entry conversion failed: {}", e),
            })?;

            if entry.is_null() {
                return Err(KeyringError::HardwareNotAvailable {
                    reason: format!("AES wrapper key '{}' not found", self.wrapper_key_alias),
                });
            }

            let secret_key = env
                .call_method(&entry, "getSecretKey", "()Ljavax/crypto/SecretKey;", &[])
                .map_err(|e| KeyringError::HardwareNotAvailable {
                    reason: format!("getSecretKey failed: {}", e),
                })?;

            let secret_key = secret_key
                .l()
                .map_err(|e| KeyringError::HardwareNotAvailable {
                    reason: format!("SecretKey conversion failed: {}", e),
                })?;

            // Create GCMParameterSpec with the IV
            let gcm_spec_class = env
                .find_class("javax/crypto/spec/GCMParameterSpec")
                .map_err(|e| KeyringError::HardwareNotAvailable {
                    reason: format!("GCMParameterSpec class not found: {}", e),
                })?;

            let iv_array = env.byte_array_from_slice(iv_bytes).map_err(|e| {
                KeyringError::HardwareNotAvailable {
                    reason: format!("Failed to create IV array: {}", e),
                }
            })?;

            // GCM tag length in bits (128 bits = 16 bytes)
            let gcm_spec = env
                .new_object(
                    gcm_spec_class,
                    "(I[B)V",
                    &[JValue::Int(128), JValue::Object(&iv_array)],
                )
                .map_err(|e| KeyringError::HardwareNotAvailable {
                    reason: format!("GCMParameterSpec construction failed: {}", e),
                })?;

            // Create Cipher instance
            let transformation = env.new_string("AES/GCM/NoPadding").map_err(|e| {
                KeyringError::HardwareNotAvailable {
                    reason: format!("String creation failed: {}", e),
                }
            })?;

            let cipher_class = env.find_class("javax/crypto/Cipher").map_err(|e| {
                KeyringError::HardwareNotAvailable {
                    reason: format!("Cipher class not found: {}", e),
                }
            })?;

            let cipher = env
                .call_static_method(
                    cipher_class,
                    "getInstance",
                    "(Ljava/lang/String;)Ljavax/crypto/Cipher;",
                    &[JValue::Object(&transformation.into())],
                )
                .map_err(|e| KeyringError::HardwareNotAvailable {
                    reason: format!("Cipher.getInstance failed: {}", e),
                })?;

            let cipher = cipher.l().map_err(|e| KeyringError::HardwareNotAvailable {
                reason: format!("Cipher conversion failed: {}", e),
            })?;

            // Init cipher for decryption (DECRYPT_MODE = 2)
            env.call_method(
                &cipher,
                "init",
                "(ILjava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;)V",
                &[
                    JValue::Int(2),
                    JValue::Object(&secret_key),
                    JValue::Object(&gcm_spec),
                ],
            )
            .map_err(|e| KeyringError::HardwareNotAvailable {
                reason: format!("Cipher.init failed: {}", e),
            })?;

            // Decrypt the ciphertext
            let ciphertext_array = env.byte_array_from_slice(ciphertext_bytes).map_err(|e| {
                KeyringError::HardwareNotAvailable {
                    reason: format!("Failed to create ciphertext array: {}", e),
                }
            })?;

            let plaintext = match env.call_method(
                &cipher,
                "doFinal",
                "([B)[B",
                &[JValue::Object(&ciphertext_array)],
            ) {
                Ok(result) => result,
                Err(e) => {
                    error!(
                        wrapper_alias = %self.wrapper_key_alias,
                        "AES-GCM decryption failed (authentication failure?): {}", e
                    );
                    return Err(KeyringError::HardwareNotAvailable {
                        reason: format!("Decryption failed: {}", e),
                    });
                },
            };

            let plaintext_obj = plaintext
                .l()
                .map_err(|e| KeyringError::HardwareNotAvailable {
                    reason: format!("Plaintext conversion failed: {}", e),
                })?;

            let plaintext_array: JByteArray = plaintext_obj.into();
            let result = env.convert_byte_array(&plaintext_array);
            wipe_java_bytes(env, &plaintext_array);
            let result = result.map_err(|e| KeyringError::HardwareNotAvailable {
                reason: format!("Plaintext byte array conversion failed: {}", e),
            })?;

            debug!(
                wrapper_alias = %self.wrapper_key_alias,
                plaintext_len = result.len(),
                "AES-GCM decryption complete"
            );

            Ok(result)
        })
    }

    #[cfg(target_os = "android")]
    async fn jni_delete_aes_wrapper_key(&self) -> Result<(), KeyringError> {
        with_java(|env| {
            let keystore = AndroidKeystoreSigner::get_keystore(env)?;

            let alias_str = env.new_string(&self.wrapper_key_alias).map_err(|e| {
                KeyringError::HardwareNotAvailable {
                    reason: format!("JNI string creation failed: {}", e),
                }
            })?;

            env.call_method(
                &keystore,
                "deleteEntry",
                "(Ljava/lang/String;)V",
                &[JValue::Object(&alias_str.into())],
            )
            .map_err(|e| {
                warn!(
                    wrapper_alias = %self.wrapper_key_alias,
                    "deleteEntry failed: {}", e
                );
                KeyringError::HardwareNotAvailable {
                    reason: format!("deleteEntry failed: {}", e),
                }
            })?;

            Ok(())
        })
    }
}

/// Run `f` with this thread attached to the JavaVM.
///
/// The one way into Java here. Nothing leaves it with an exception pending,
/// whether `f` failed or passed over a failed call: with one pending, the next
/// call into Java, or the thread's end, can take the process down.
#[cfg(target_os = "android")]
pub(crate) fn with_java<T>(
    f: impl FnOnce(&mut JNIEnv<'_>) -> Result<T, KeyringError>,
) -> Result<T, KeyringError> {
    let vm = get_java_vm().ok_or_else(|| KeyringError::HardwareNotAvailable {
        reason: "JNI not initialized".into(),
    })?;
    let mut env = vm
        .attach_current_thread()
        .map_err(|e| KeyringError::HardwareNotAvailable {
            reason: format!("JNI attach failed: {}", e),
        })?;
    let out = f(&mut env);
    clear_exception(&env);
    out
}

/// Clear an exception a failed call left pending. No other call into Java may
/// run while one is, so this is asked wherever a failure is passed over.
#[cfg(target_os = "android")]
pub(crate) fn clear_exception(env: &JNIEnv<'_>) {
    if env.exception_check().unwrap_or(true) {
        let _ = env.exception_clear();
    }
}

/// Ask that the key `builder` describes be made in StrongBox. A device whose
/// API does not know the request makes the key in its TEE.
#[cfg(target_os = "android")]
pub(crate) fn ask_for_strongbox(env: &mut JNIEnv<'_>, builder: &JObject<'_>) {
    let asked = env.call_method(
        builder,
        "setIsStrongBoxBacked",
        "(Z)Landroid/security/keystore/KeyGenParameterSpec$Builder;",
        &[JValue::Bool(1)],
    );
    if asked.is_err() {
        clear_exception(env);
    }
}

/// Overwrite a Java `byte[]` that held plaintext with zeros, so the array the
/// garbage collector later frees holds none of it. A pending Java exception
/// is cleared first, since no other JNI call may run while one is pending;
/// the caller's error is returned as before. A refusal is logged, and the
/// bytes then stay until the collector reuses the memory. The cipher's own
/// buffers are the Keystore's, and are not reached.
#[cfg(target_os = "android")]
pub(crate) fn wipe_java_bytes(env: &JNIEnv<'_>, array: &JByteArray<'_>) {
    clear_exception(env);
    let wiped = env.get_array_length(array).and_then(|len| {
        let zeros = vec![0_i8; usize::try_from(len).unwrap_or(0)];
        env.set_byte_array_region(array, 0, &zeros)
    });
    if let Err(e) = wiped {
        warn!(
            error = %e,
            "Android: a plaintext Java array could not be overwritten"
        );
    }
}

/// How often a Keystore that answers with an error is asked before the error
/// counts, and the wait before the second try (doubled for the third).
#[cfg(target_os = "android")]
const OPEN_TRIES: u32 = 3;
#[cfg(target_os = "android")]
const OPEN_WAIT: std::time::Duration = std::time::Duration::from_millis(50);

#[cfg(target_os = "android")]
impl crate::agent_key::SealedKeyHome for HardwareWrappedEd25519Signer {
    fn custody(&self) -> crate::KeyCustody {
        crate::KeyCustody::AndroidKeystore
    }

    fn holds_key(&self) -> bool {
        self.encrypted_key_path.exists()
    }

    fn files(&self) -> Vec<std::path::PathBuf> {
        vec![self.encrypted_key_path.clone()]
    }

    fn open(&self) -> Result<crate::agent_key::Seed, KeyringError> {
        let mut wait = OPEN_WAIT;
        for _ in 1..OPEN_TRIES {
            match crate::rt::keyring_block_on(self.open_key_file()) {
                // No JavaVM: waiting does not bring one.
                Err(e) if get_java_vm().is_some() => {
                    warn!(error = %e, "the agent's key did not open; asking again");
                },
                other => return other,
            }
            std::thread::sleep(wait);
            wait *= 2;
        }
        crate::rt::keyring_block_on(self.open_key_file())
    }

    fn seal(&self, seed: &crate::agent_key::Seed) -> Result<(), KeyringError> {
        crate::rt::keyring_block_on(self.import_key(&seed[..]))
    }

    /// The wrapper key stays in the Keystore: it opens nothing by itself, and
    /// another home of this app may have a key under it.
    fn remove(&self) -> Result<(), KeyringError> {
        *self.cached_signing_key.lock().unwrap() = None;
        std::fs::remove_file(&self.encrypted_key_path).map_err(|e| {
            KeyringError::StorageFailed {
                reason: format!("Failed to delete encrypted key file: {}", e),
            }
        })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_android_signer_creation() {
        #[cfg(target_os = "android")]
        {
            let signer = AndroidKeystoreSigner::new("test_key", false);
            assert!(signer.is_ok());
            assert_eq!(signer.unwrap().algorithm(), ClassicalAlgorithm::EcdsaP256);
        }
    }

    #[test]
    fn test_hardware_wrapped_ed25519_creation() {
        #[cfg(target_os = "android")]
        {
            let signer =
                HardwareWrappedEd25519Signer::new("test_ed25519", "/tmp/ciris_test", false);
            assert!(signer.is_ok());
        }
    }
}
