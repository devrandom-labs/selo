//! The witness signer an operator chose: read from its seed file while the configuration is
//! checked, and reached over its socket or service only once the daemon runs.

use selo_actors::{RemoteCustodyWitnessSigner, SoftwareWitnessSigner};
use selo_core::{KeyAlgorithm, KeyTransferability, SecretSeed, SoftwareKeyPair};
use zeroize::Zeroizing;

use super::DaemonError;
use super::inputs::load_seed_bytes;
use crate::cli::WitnessSignerTarget;
use crate::kms_custody::{
    ConfiguredWitnessSigner, UdsKmsConfig, UdsKmsRawCustody, WitnessKeyCustody,
};
#[cfg(feature = "gcp-kms")]
use crate::kms_custody::{GcpKmsConfig, GcpKmsRawCustody};

/// Where the witness key is, as far as can be known without opening a socket.
pub(super) enum WitnessKeyChoice {
    /// In the node's memory, read from its seed file.
    Software(SoftwareKeyPair),
    /// Behind the `selo-kms-pkcs11` sidecar.
    UdsKms(UdsKmsConfig),
    /// In Google Cloud KMS.
    #[cfg(feature = "gcp-kms")]
    GcpKms(GcpKmsConfig),
}

/// The non-transferable Ed25519 key whose 32-byte seed is in `seed`.
pub(super) fn software_key(seed: &Zeroizing<[u8; 32]>) -> Result<SoftwareKeyPair, DaemonError> {
    let mut seed_copy = Zeroizing::new(**seed);
    SoftwareKeyPair::from_seed_with_transferability(
        KeyAlgorithm::Ed25519,
        KeyTransferability::NonTransferable,
        SecretSeed::from_bytes(&mut seed_copy).map_err(DaemonError::Custody)?,
    )
    .map_err(DaemonError::Custody)
}

/// Read the witness key `target` names when it is a seed file, and keep the address of a
/// remote one.
///
/// # Errors
/// Returns [`DaemonError`] for an unreadable or malformed seed file, and
/// [`DaemonError::UnservedOption`] for Cloud KMS in a build without it.
pub(super) fn witness_key_choice(
    target: &WitnessSignerTarget,
) -> Result<WitnessKeyChoice, DaemonError> {
    match target {
        WitnessSignerTarget::Software { seed_file } => {
            software_key(&load_seed_bytes(seed_file)?).map(WitnessKeyChoice::Software)
        }
        WitnessSignerTarget::UdsKms {
            socket_path,
            key_label,
            expected_witness_aid,
            request_timeout,
        } => Ok(WitnessKeyChoice::UdsKms(UdsKmsConfig {
            socket_path: socket_path.clone(),
            key_label: key_label.clone(),
            expected_witness: expected_witness_aid.clone(),
            request_timeout: *request_timeout,
        })),
        #[cfg(feature = "gcp-kms")]
        WitnessSignerTarget::GcpKms {
            key_version_name,
            expected_witness_aid,
            endpoint_override,
            request_timeout,
        } => Ok(WitnessKeyChoice::GcpKms(GcpKmsConfig {
            key_version_name: key_version_name.clone(),
            expected_witness: expected_witness_aid.clone(),
            endpoint_override: endpoint_override.clone(),
            request_timeout: *request_timeout,
        })),
        #[cfg(not(feature = "gcp-kms"))]
        WitnessSignerTarget::GcpKms { .. } => Err(DaemonError::UnservedOption {
            option: "a Cloud KMS witness signer",
        }),
    }
}

/// A witness signer, opened, and the custody its watch checks.
pub(super) struct OpenedWitnessSigner {
    /// Signs the witness's receipts.
    pub(super) signer: ConfiguredWitnessSigner,
    /// Where the key is, as the custody watch checks it.
    pub(super) custody: WitnessKeyCustody,
}

/// Open the signer `choice` names, proving a remote key is the expected witness's before
/// anything is signed with it.
///
/// # Errors
/// Returns [`DaemonError::KmsCustody`] if a remote key cannot be reached or is not the
/// expected witness's, and [`DaemonError::Identity`] for a key no witness is named by.
pub(super) async fn open_witness_signer(
    choice: WitnessKeyChoice,
) -> Result<OpenedWitnessSigner, DaemonError> {
    match choice {
        WitnessKeyChoice::Software(key) => SoftwareWitnessSigner::new(key)
            .map(|signer| OpenedWitnessSigner {
                signer: ConfiguredWitnessSigner::Software(signer),
                custody: WitnessKeyCustody::InMemory,
            })
            .map_err(DaemonError::Identity),
        WitnessKeyChoice::UdsKms(config) => {
            let custody = UdsKmsRawCustody::connect_and_verify(config)
                .await
                .map_err(DaemonError::KmsCustody)?;
            let verifying_key = custody.verifying_key().clone();
            let max_body_bytes = custody.max_signable_body_bytes();
            let watched = WitnessKeyCustody::UdsKms(custody.clone());
            RemoteCustodyWitnessSigner::new(custody, verifying_key, max_body_bytes)
                .map(|signer| OpenedWitnessSigner {
                    signer: ConfiguredWitnessSigner::UdsKms(Box::new(signer)),
                    custody: watched,
                })
                .map_err(DaemonError::Identity)
        }
        #[cfg(feature = "gcp-kms")]
        WitnessKeyChoice::GcpKms(config) => {
            let custody = GcpKmsRawCustody::connect_and_verify(config)
                .await
                .map_err(DaemonError::KmsCustody)?;
            let verifying_key = custody.verifying_key().clone();
            let max_body_bytes = custody.max_signable_body_bytes();
            let watched = WitnessKeyCustody::GcpKms(custody.clone());
            RemoteCustodyWitnessSigner::new(custody, verifying_key, max_body_bytes)
                .map(|signer| OpenedWitnessSigner {
                    signer: ConfiguredWitnessSigner::GcpKms(Box::new(signer)),
                    custody: watched,
                })
                .map_err(DaemonError::Identity)
        }
    }
}
