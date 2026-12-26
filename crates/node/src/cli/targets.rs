//! What an operator can point `selo-node` at: a store, a schema migration, a witness signer.

use std::path::{Path, PathBuf};
use std::time::Duration;

use secrecy::{ExposeSecret, SecretString};
use selo_bombay::{
    MeshAidError, SeloIdentityError, WitnessBindingError, WitnessPeerRef,
    bootstrap_witness_infra_aid, infra_mesh_node,
};
use selo_core::{InfraNodeAid, RoleIdentifierError};
use subtle::ConstantTimeEq;

use crate::telemetry::{EndpointUrlError, endpoint_base_url};

const SEED_FILE_SCHEME: &str = "seed-file://";
const UDS_KMS_SCHEME: &str = "uds-kms://";
const GCP_KMS_SCHEME: &str = "gcp-kms://";
const KEY_VERSION_SEGMENT: &str = "/cryptoKeyVersions/";

/// Storage backend location selected via `--store` / `--data-dir` / `SELO_DATA_DIR`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StoreTarget {
    /// Local `Durability::SyncAll` Fjall directory (`fjall://<path>` or plain `<path>`).
    Fjall(PathBuf),
    /// PostgreSQL database (`postgres://...` or `postgresql://...`).
    Postgres {
        /// Connection URL, which may carry a password.
        url: PostgresUrl,
    },
}

/// A PostgreSQL connection URL. Its text is never printed, because it may carry a password.
#[derive(Clone, Debug)]
pub struct PostgresUrl(SecretString);

impl PostgresUrl {
    /// Keep `url` secret.
    #[must_use]
    pub const fn new(url: SecretString) -> Self {
        Self(url)
    }

    /// The URL's text, for opening the connection.
    #[must_use]
    pub fn expose(&self) -> &str {
        self.0.expose_secret()
    }
}

impl PartialEq for PostgresUrl {
    fn eq(&self, other: &Self) -> bool {
        self.expose()
            .as_bytes()
            .ct_eq(other.expose().as_bytes())
            .into()
    }
}

impl Eq for PostgresUrl {}

/// What the node does about the schema of its PostgreSQL store before serving.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum MigrationMode {
    /// Check that the schema is there, and stop if it is not.
    #[default]
    ValidateOnly,
    /// Bring the schema up to date, then serve (`--migrate-on-start`).
    MigrateThenServe,
    /// Bring the schema up to date, then exit (`--migrate-only`).
    MigrateThenExit,
}

/// Where the key a witness signs receipts with is held.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WitnessSignerTarget {
    /// In the node's memory, read from a seed file.
    Software {
        /// 32-byte raw or 64-character hex seed file.
        seed_file: PathBuf,
    },
    /// Behind the `selo-kms-pkcs11` sidecar (`uds-kms://...`).
    UdsKms {
        /// Unix domain socket of the sidecar.
        socket_path: PathBuf,
        /// Label the sidecar holds the key under.
        key_label: String,
        /// The witness the key must be the key of (`--expected-witness-aid`).
        expected_witness_aid: InfraNodeAid,
        /// Longest the node waits for one answer.
        request_timeout: Duration,
    },
    /// In Google Cloud KMS (`gcp-kms://...`).
    GcpKms {
        /// Full resource name of the key version.
        key_version_name: String,
        /// The witness the key must be the key of (`--expected-witness-aid`).
        expected_witness_aid: InfraNodeAid,
        /// Service URL to use instead of Google's own.
        endpoint_override: Option<String>,
        /// Longest the node waits for one answer.
        request_timeout: Duration,
    },
}

/// Why a `--signer` URI names no witness signer.
///
/// No variant repeats the URI, which may carry a secret.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SignerUriError {
    /// A `seed-file://` URI names no file.
    #[error("a seed-file:// signer names no file")]
    NoSeedFile,
    /// A `uds-kms://` URI names no socket.
    #[error("a uds-kms:// signer names no socket path")]
    NoSocketPath,
    /// A `uds-kms://` URI names no key label.
    #[error("a uds-kms:// signer names no key_label")]
    NoKeyLabel,
    /// A `gcp-kms://` URI names no key version.
    #[error("a gcp-kms:// signer names no projects/.../cryptoKeyVersions/<n> key version")]
    NoKeyVersion,
    /// The URI carries a parameter its scheme does not take, or one parameter twice.
    #[error("the signer URI carries a parameter its scheme does not take")]
    UnknownParameter,
    /// The `endpoint` of a `gcp-kms://` URI is refused.
    #[error("the endpoint of a gcp-kms:// signer is refused")]
    Endpoint(#[source] EndpointUrlError),
}

/// Why `--expected-witness-aid` names no witness.
#[derive(Debug, thiserror::Error)]
pub enum ExpectedWitnessError {
    /// The text is not a non-transferable identifier.
    #[error("--expected-witness-aid is not a non-transferable identifier")]
    Unparsable(#[source] RoleIdentifierError),
    /// The identifier's key is of a kind no witness signs receipts with.
    #[error("--expected-witness-aid is not the key of a witness: {0}")]
    NotAWitnessKey(#[source] Box<SeloIdentityError>),
}

/// Why an entry of `--witnesses` names no witness and mesh node.
#[derive(Debug, thiserror::Error)]
pub enum WitnessEntryError {
    /// The entry is neither `<aid>` nor `<transport_aid>=<witness_aid>`.
    #[error("{0}")]
    Unparsable(#[source] WitnessBindingError),
    /// The witness's key is of a kind no witness signs receipts with.
    #[error("the witness has a key no witness signs receipts with: {0}")]
    NotAWitnessKey(#[source] Box<SeloIdentityError>),
}

/// A KMS signer as its URI names it, before the witness it must sign as is known.
enum KmsSignerUri<'uri> {
    Uds {
        socket_path: &'uri str,
        key_label: &'uri str,
    },
    Gcp {
        key_version_name: &'uri str,
        endpoint_override: Option<&'uri str>,
    },
}

/// What `--signer` names, as the command line gives it.
pub(super) struct SignerChoice<'input> {
    /// The `--signer` URI, if given.
    pub(super) uri: Option<&'input str>,
    /// The `--signer-seed-file`, if given.
    pub(super) seed_file: Option<&'input Path>,
    /// The `--expected-witness-aid`, if given.
    pub(super) expected_witness: Option<&'input str>,
    /// How long to wait for a KMS signer's answer.
    pub(super) request_timeout: Duration,
}

/// Why a signer choice names no signer, as the command line reports it.
#[derive(Debug)]
pub(super) enum SignerChoiceError {
    /// A required option is missing.
    Missing(&'static str),
    /// The URI's scheme names no signer.
    UnknownScheme,
    /// The URI is malformed.
    Uri(SignerUriError),
    /// The expected witness is refused.
    ExpectedWitness(ExpectedWitnessError),
}

/// The keys a signer choice names.
pub(super) struct ResolvedSigner {
    /// The file the node's mesh identity is read from.
    pub(super) seed_file: PathBuf,
    /// The signer of the witness's receipts.
    pub(super) witness: WitnessSignerTarget,
}

impl SignerChoice<'_> {
    /// The file the node's mesh identity is read from, and the witness signer.
    ///
    /// A KMS signer still needs `--signer-seed-file`, because the node's mesh identity is
    /// always a local key, and needs `--expected-witness-aid`, the witness its key must be of.
    pub(super) fn resolve(self) -> Result<ResolvedSigner, SignerChoiceError> {
        let seed_file = self.seed_file.map(Path::to_path_buf);
        let Some(uri) = self.uri.filter(|uri| *uri != "software") else {
            let seed_file = seed_file.ok_or(SignerChoiceError::Missing("--signer-seed-file"))?;
            let witness = WitnessSignerTarget::Software {
                seed_file: seed_file.clone(),
            };
            return Ok(ResolvedSigner { seed_file, witness });
        };
        if let Some(path) = uri.strip_prefix(SEED_FILE_SCHEME) {
            let witness_seed = non_empty(path, SignerUriError::NoSeedFile)?;
            let witness = WitnessSignerTarget::Software {
                seed_file: PathBuf::from(witness_seed),
            };
            return Ok(ResolvedSigner {
                seed_file: seed_file.unwrap_or_else(|| PathBuf::from(witness_seed)),
                witness,
            });
        }
        let kms = parse_kms_uri(uri)?;
        let seed_file = seed_file.ok_or(SignerChoiceError::Missing("--signer-seed-file"))?;
        let expected = self
            .expected_witness
            .ok_or(SignerChoiceError::Missing("--expected-witness-aid"))
            .and_then(|text| {
                parse_expected_witness(text).map_err(SignerChoiceError::ExpectedWitness)
            })?;
        Ok(ResolvedSigner {
            seed_file,
            witness: kms.with_witness(expected, self.request_timeout),
        })
    }
}

impl KmsSignerUri<'_> {
    fn with_witness(
        self,
        expected_witness_aid: InfraNodeAid,
        request_timeout: Duration,
    ) -> WitnessSignerTarget {
        match self {
            Self::Uds {
                socket_path,
                key_label,
            } => WitnessSignerTarget::UdsKms {
                socket_path: PathBuf::from(socket_path),
                key_label: key_label.to_owned(),
                expected_witness_aid,
                request_timeout,
            },
            Self::Gcp {
                key_version_name,
                endpoint_override,
            } => WitnessSignerTarget::GcpKms {
                key_version_name: key_version_name.to_owned(),
                expected_witness_aid,
                endpoint_override: endpoint_override.map(str::to_owned),
                request_timeout,
            },
        }
    }
}

fn non_empty(text: &str, missing: SignerUriError) -> Result<&str, SignerChoiceError> {
    (!text.is_empty())
        .then_some(text)
        .ok_or(SignerChoiceError::Uri(missing))
}

/// The one parameter `query` carries, named `name`; no other parameter is taken.
fn sole_parameter<'uri>(
    query: &'uri str,
    name: &str,
) -> Result<Option<&'uri str>, SignerChoiceError> {
    if query.is_empty() {
        return Ok(None);
    }
    match query.split_once('=') {
        Some((key, value)) if key == name && !value.contains(['&', '=']) => Ok(Some(value)),
        _ => Err(SignerChoiceError::Uri(SignerUriError::UnknownParameter)),
    }
}

fn parse_kms_uri(uri: &str) -> Result<KmsSignerUri<'_>, SignerChoiceError> {
    if let Some(rest) = uri.strip_prefix(UDS_KMS_SCHEME) {
        let (socket_path, query) = rest.split_once('?').unwrap_or((rest, ""));
        let socket_path = non_empty(socket_path, SignerUriError::NoSocketPath)?;
        let key_label = sole_parameter(query, "key_label")?
            .filter(|label| !label.is_empty())
            .ok_or(SignerChoiceError::Uri(SignerUriError::NoKeyLabel))?;
        return Ok(KmsSignerUri::Uds {
            socket_path,
            key_label,
        });
    }
    if let Some(rest) = uri.strip_prefix(GCP_KMS_SCHEME) {
        let (key_version_name, query) = rest.split_once('?').unwrap_or((rest, ""));
        if !is_key_version_name(key_version_name) {
            return Err(SignerChoiceError::Uri(SignerUriError::NoKeyVersion));
        }
        let endpoint_override = sole_parameter(query, "endpoint")?
            .map(|endpoint| {
                endpoint_base_url(endpoint)
                    .map_err(|source| SignerChoiceError::Uri(SignerUriError::Endpoint(source)))
            })
            .transpose()?;
        return Ok(KmsSignerUri::Gcp {
            key_version_name,
            endpoint_override,
        });
    }
    Err(SignerChoiceError::UnknownScheme)
}

/// Whether `name` is `projects/<p>/.../cryptoKeyVersions/<n>`, with no empty segment.
fn is_key_version_name(name: &str) -> bool {
    name.starts_with("projects/")
        && name
            .rsplit_once(KEY_VERSION_SEGMENT)
            .is_some_and(|(_key, version)| !version.is_empty() && !version.contains('/'))
        && name.split('/').all(|segment| !segment.is_empty())
}

/// The witness `text` names, once its key is of a kind witnesses sign receipts with.
fn parse_expected_witness(text: &str) -> Result<InfraNodeAid, ExpectedWitnessError> {
    let aid = InfraNodeAid::parse(text).map_err(ExpectedWitnessError::Unparsable)?;
    is_witness_key(&aid)
        .map(|()| aid)
        .map_err(|refused| ExpectedWitnessError::NotAWitnessKey(Box::new(refused)))
}

/// The gateway `text` names, once a mesh node can be addressed by it.
///
/// # Errors
/// Returns [`MeshAidError`] if `text` is not a non-transferable identifier Bombay admits as
/// a node.
pub(super) fn parse_gateway_aid(text: &str) -> Result<InfraNodeAid, MeshAidError> {
    let aid = InfraNodeAid::parse(text).map_err(|source| MeshAidError::Role { source })?;
    infra_mesh_node(&aid)?;
    Ok(aid)
}

/// The witness an `entry` of `--witnesses` names, and the mesh node it is reached at.
///
/// # Errors
/// Returns [`WitnessEntryError`] if `entry` does not parse, or no witness signs receipts with
/// the witness's key.
pub(super) fn parse_witness_entry(entry: &str) -> Result<WitnessPeerRef, WitnessEntryError> {
    let peer = WitnessPeerRef::parse(entry).map_err(WitnessEntryError::Unparsable)?;
    is_witness_key(&peer.witness)
        .map(|()| peer)
        .map_err(|refused| WitnessEntryError::NotAWitnessKey(Box::new(refused)))
}

/// Whether the witness `aid` names has a key witnesses sign receipts with.
fn is_witness_key(aid: &InfraNodeAid) -> Result<(), SeloIdentityError> {
    bootstrap_witness_infra_aid(&aid.verifying_key()).map(drop)
}
