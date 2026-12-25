//! did:webs resolution: a DID whose document is served from a web origin and proved by the
//! key event log of the identifier it ends in.
//!
//! The web origin is trusted for nothing. The log authenticates the keys, a designated
//! aliases credential issued by the same identifier authorizes the origin, and the document
//! has to say what those two say.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use cesr_stream::{CesrStreamScanner, FinalStep};
use keri::{KeyState, RegistryRequirement, VerifiedCredentialGraph};
use keri_codec::{Deserialize, JsonLimits, Message, MessageError, ReceiptMessage};
use keri_events::{Acdc, AcdcField, Identifier};

use crate::VerificationPolicy;
use crate::authorization_chain::CustomSchemaPolicy;
use crate::credential_graph::{
    CredentialIndex, CredentialSources, GraphEvidence, GraphShape, attributes_view, verify_graph,
};
use crate::did_document::{DocumentEvidence, check_document};
use crate::error::VerifyError;
use crate::event_coordinate::EventCoordinate;
use crate::kel::{VerifiedKel, verify_parsed_single_aid};
use crate::kel_bundle::KelBundle;
use crate::kel_stream::{
    ParsedKelStream, PendingEvent, ensure_no_orphan_receipts, push_detached_receipt,
    push_or_coalesce_event,
};
use crate::known_schemas::{
    DESIGNATED_ALIASES_PRIVATE_SCHEMA_SAID, DESIGNATED_ALIASES_PUBLIC_SCHEMA_SAID,
    check_known_structures,
};
use crate::qualified_text::{identifier_text, parse_identifier};
use crate::signature_budget::SignatureBudget;
use crate::stream_bounds::{check_stream_size, increment_frame_count};
use crate::tel_ledger::{MessageHead, PendingTelMessages, StandingHorizon, TelLedger};

const SCHEME: &str = "did:webs:";

/// Longest DNS name and label (RFC 1035 §2.3.4).
const MAX_HOST_BYTES: usize = 253;
const MAX_HOST_LABEL_BYTES: usize = 63;

/// Whether a did:webs identifier may name its host's root.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DidWebsPathPolicy {
    /// Require at least one path segment between the host and the AID.
    PathRequired,
    /// Also accept the AID right after the host.
    AllowOriginAidPath,
}

/// A parsed `did:webs:<host>[%3A<port>][:<path>…]:<aid>` identifier.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DidWebsUri {
    text: String,
    host: String,
    port: Option<u16>,
    path_segments: Vec<String>,
    aid: Identifier<'static>,
}

impl DidWebsUri {
    /// Parse `uri` under [`DidWebsPathPolicy::PathRequired`].
    ///
    /// # Errors
    /// See [`Self::parse_with_policy`].
    pub fn parse(uri: &str) -> Result<Self, DidWebsVerifyError> {
        Self::parse_with_policy(uri, DidWebsPathPolicy::PathRequired)
    }

    /// Parse `uri` under `policy`.
    ///
    /// # Errors
    /// [`DidWebsVerifyError::InvalidDidUri`] if the host, port, a path segment or the AID is
    /// malformed, or a segment could climb out of its directory, plainly or percent-encoded.
    /// [`DidWebsVerifyError::MissingRequiredPath`] if `policy` wants a path and there is none.
    pub fn parse_with_policy(
        uri: &str,
        policy: DidWebsPathPolicy,
    ) -> Result<Self, DidWebsVerifyError> {
        let (authority, location) = uri
            .strip_prefix(SCHEME)
            .and_then(|rest| rest.split_once(':'))
            .ok_or(DidWebsVerifyError::InvalidDidUri)?;
        let Authority { host, port } =
            parse_authority(authority).ok_or(DidWebsVerifyError::InvalidDidUri)?;
        let mut path_segments: Vec<String> = location.split(':').map(String::from).collect();
        let aid = path_segments
            .pop()
            .and_then(|text| parse_identifier(&text))
            .ok_or(DidWebsVerifyError::InvalidDidUri)?;
        path_segments
            .iter()
            .try_for_each(|segment| check_segment(segment))
            .ok_or(DidWebsVerifyError::InvalidDidUri)?;
        if path_segments.is_empty() && policy == DidWebsPathPolicy::PathRequired {
            return Err(DidWebsVerifyError::MissingRequiredPath);
        }
        Ok(Self {
            text: String::from(uri),
            host: String::from(host),
            port,
            path_segments,
            aid,
        })
    }

    /// The identifier exactly as parsed.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// Host the document is served from.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Port, if it is not the default one.
    #[must_use]
    pub const fn port(&self) -> Option<u16> {
        self.port
    }

    /// Path segments between the host and the AID, percent-encoded as given.
    #[must_use]
    pub fn path_segments(&self) -> &[String] {
        &self.path_segments
    }

    /// The AID the identifier ends in.
    #[must_use]
    pub const fn aid(&self) -> &Identifier<'static> {
        &self.aid
    }

    /// Where the DID document is served.
    #[must_use]
    pub fn did_json_https_url(&self) -> String {
        self.https_url("did.json")
    }

    /// Where the key and registry events behind the document are served.
    #[must_use]
    pub fn keri_cesr_https_url(&self) -> String {
        self.https_url("keri.cesr")
    }

    fn https_url(&self, file: &str) -> String {
        let port = self.port.map(|port| format!(":{port}")).unwrap_or_default();
        let aid = identifier_text(&self.aid);
        let path: Vec<&str> = self
            .path_segments
            .iter()
            .map(String::as_str)
            .chain([aid.as_str(), file])
            .collect();
        format!("https://{}{port}/{}", self.host, path.join("/"))
    }
}

struct Authority<'u> {
    host: &'u str,
    port: Option<u16>,
}

fn parse_authority(authority: &str) -> Option<Authority<'_>> {
    let Some((host, encoded_port)) = authority.split_once('%') else {
        check_host(authority)?;
        return Some(Authority {
            host: authority,
            port: None,
        });
    };
    check_host(host)?;
    let digits = encoded_port
        .strip_prefix("3A")
        .or_else(|| encoded_port.strip_prefix("3a"))
        .filter(|digits| {
            // A leading zero would give one origin several identifiers.
            !digits.starts_with('0') && digits.bytes().all(|byte| byte.is_ascii_digit())
        })?;
    Some(Authority {
        host,
        port: Some(digits.parse().ok()?),
    })
}

/// Accept a DNS name. A numeric last label would make it an IPv4 address, which did:web and
/// did:webs exclude.
fn check_host(host: &str) -> Option<()> {
    if host.len() > MAX_HOST_BYTES {
        return None;
    }
    let mut last = "";
    for label in host.split('.') {
        let well_formed = (1..=MAX_HOST_LABEL_BYTES).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-');
        if !well_formed {
            return None;
        }
        last = label;
    }
    last.bytes()
        .any(|byte| !byte.is_ascii_digit())
        .then_some(())
}

/// Accept a segment of DID `idchar`s (DID Core §3.1) that is one plain file name once decoded.
fn check_segment(segment: &str) -> Option<()> {
    if matches!(segment, "" | "." | "..") {
        return None;
    }
    let mut rest = segment.as_bytes();
    while let Some((byte, tail)) = rest.split_first() {
        rest = match byte {
            b'%' => decode_harmless_byte(tail)?,
            b'.' | b'-' | b'_' => tail,
            other if other.is_ascii_alphanumeric() => tail,
            _ => return None,
        };
    }
    Some(())
}

/// Skip the two hex digits that open `tail`, unless they encode a byte that would change
/// which file the path names.
fn decode_harmless_byte(tail: &[u8]) -> Option<&[u8]> {
    let (digits, rest) = tail.split_first_chunk::<2>()?;
    if !digits.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let decoded = core::str::from_utf8(digits)
        .ok()
        .and_then(|digits| u8::from_str_radix(digits, 16).ok())?;
    let hazardous = decoded.is_ascii_control() || matches!(decoded, b'.' | b'/' | b'\\' | b'%');
    (!hazardous).then_some(rest)
}

/// Whether a did:webs identifier is still controlled by keys.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DidLifecycleStatus {
    /// Its keys can sign.
    Active,
    /// Its log rotated to no next keys, which ends it. An identifier created without next
    /// keys never could rotate, and stays active.
    Deactivated,
}

impl DidLifecycleStatus {
    /// The status `state` puts its identifier in.
    #[must_use]
    pub fn from_key_state(state: &KeyState<'_>) -> Self {
        if state.last_establishment().sn.value() > 0 && state.next_keys().is_empty() {
            Self::Deactivated
        } else {
            Self::Active
        }
    }
}

/// A did:webs document that says what its key event log says.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedDidWebsBundle {
    /// The resolved identifier.
    pub did: DidWebsUri,
    /// The AID whose log proves it.
    pub aid: Identifier<'static>,
    /// Whether the identifier is still controlled by keys.
    pub lifecycle: DidLifecycleStatus,
    /// Every alias the designated aliases credential authorizes, the resolved one included.
    pub authorized_aliases: Vec<String>,
    /// Sequence number of the latest event of the log.
    pub version_sn: u128,
}

/// Why a did:webs identifier or its bundle was refused.
#[derive(Debug, thiserror::Error)]
pub enum DidWebsVerifyError {
    /// The identifier is malformed.
    #[error("invalid did:webs URI syntax, host, port, traversal segment, or AID")]
    InvalidDidUri,
    /// The identifier has no path and the policy wants one.
    #[error("did:webs path segment is required by DidWebsPathPolicy::PathRequired")]
    MissingRequiredPath,
    /// `keri.cesr` does not parse or verify.
    #[error("keri.cesr KEL/TEL verification failed: {0}")]
    KeriStream(#[source] VerifyError),
    /// `keri.cesr` holds the log of another identifier.
    #[error("keri.cesr AID does not match did:webs terminal AID")]
    AidMismatch,
    /// No standing designated aliases credential of the AID lists the identifier, or the log
    /// seals a registry update about it that `keri.cesr` leaves out.
    #[error("missing, unanchored, or revoked DesignatedAliases ACDC authorizing this did:webs URI")]
    MissingOrRevokedDesignatedAliases,
    /// `did.json` is not a DID document or a resolution result holding one.
    #[error("malformed did.json document or resolution envelope")]
    MalformedDidJson,
    /// `did.json` or its metadata disagree with the key event log, or claim an alias that is
    /// not designated.
    #[error(
        "did.json id, controller, verificationMethod JWK, threshold, alsoKnownAs, or metadata contradicts KEL or DesignatedAliases"
    )]
    DocumentStateMismatch,
}

pub(crate) fn verify(
    policy: VerificationPolicy,
    did_uri: &DidWebsUri,
    did_json: &[u8],
    frames: &[&[u8]],
    delegator: Option<&VerifiedKel>,
) -> Result<VerifiedDidWebsBundle, DidWebsVerifyError> {
    let mut budget = SignatureBudget::new(policy.max_signature_verification_count());
    let stream =
        KeriCesr::parse(policy, frames, &mut budget).map_err(DidWebsVerifyError::KeriStream)?;
    if stream.aid.as_ref().is_some_and(|aid| aid != did_uri.aid()) {
        return Err(DidWebsVerifyError::AidMismatch);
    }
    let kel = verify_parsed_single_aid(policy, &stream.kel, delegator, &mut budget)
        .map_err(DidWebsVerifyError::KeriStream)?;
    let lifecycle = DidLifecycleStatus::from_key_state(&kel.state());
    let version_sn = kel.state().sn().value();
    let kels = KelBundle::single(kel);
    let ledger = TelLedger::verify(policy, &stream.registry_events, &kels)
        .map_err(DidWebsVerifyError::KeriStream)?;
    let evidence = GraphEvidence {
        kels: &kels,
        ledger: &ledger,
        horizon: StandingHorizon::Head,
    };
    let authorized_aliases = stream
        .credentials
        .iter()
        .find_map(|credential| authorized_aliases(policy, did_uri, credential, &evidence))
        .ok_or(DidWebsVerifyError::MissingOrRevokedDesignatedAliases)?;
    let kel = kels
        .kel(did_uri.aid())
        .ok_or(DidWebsVerifyError::AidMismatch)?;
    let evidence = DocumentEvidence {
        did: did_uri,
        state: kel.state(),
        lifecycle,
        authorized_aliases: &authorized_aliases,
    };
    check_document(policy, &evidence, did_json)?;
    Ok(VerifiedDidWebsBundle {
        did: did_uri.clone(),
        aid: did_uri.aid().clone(),
        lifecycle,
        authorized_aliases,
        version_sn,
    })
}

/// One credential body and what it parses to.
struct ServedCredential<'a> {
    raw: &'a [u8],
    credential: Acdc<'a>,
}

/// Contents of `keri.cesr`, sorted by kind.
struct KeriCesr<'a> {
    aid: Option<Identifier<'static>>,
    kel: ParsedKelStream<'a>,
    registry_events: PendingTelMessages<'a>,
    credentials: Vec<ServedCredential<'a>>,
}

impl<'a> KeriCesr<'a> {
    fn parse(
        policy: VerificationPolicy,
        frames: &[&'a [u8]],
        budget: &mut SignatureBudget,
    ) -> Result<Self, VerifyError> {
        let mut sorter = FrameSorter::default();
        let mut count = 0_usize;
        for frame in frames {
            check_stream_size(policy, frame)?;
            let mut remaining = *frame;
            while !remaining.is_empty() {
                count = increment_frame_count(count, policy.max_stream_frame_count())?;
                remaining = sorter.take_message(policy, remaining, budget)?;
            }
        }
        ensure_no_orphan_receipts(&sorter.events, &sorter.receipts)?;
        Ok(Self {
            aid: sorter.aid,
            kel: ParsedKelStream {
                events: sorter.events,
                receipts: sorter.receipts,
            },
            registry_events: sorter.registry_events,
            credentials: sorter.credentials,
        })
    }
}

/// [`KeriCesr`] while its frames are being read.
#[derive(Default)]
struct FrameSorter<'a> {
    aid: Option<Identifier<'static>>,
    events: Vec<PendingEvent<'a>>,
    receipts: BTreeMap<EventCoordinate, Vec<ReceiptMessage<'a>>>,
    receipt_counts: BTreeMap<EventCoordinate, usize>,
    registry_events: PendingTelMessages<'a>,
    credentials: Vec<ServedCredential<'a>>,
}

impl<'a> FrameSorter<'a> {
    /// File the message `input` opens with and return what follows it.
    fn take_message(
        &mut self,
        policy: VerificationPolicy,
        input: &'a [u8],
        budget: &mut SignatureBudget,
    ) -> Result<&'a [u8], VerifyError> {
        let head = MessageHead::of(input);
        if head == MessageHead::Credential {
            return self.take_credential(policy, input);
        }
        let genus = head.attachment_genus(policy);
        let (message, rest) = Message::parse_with_genus(input, policy.frame_limits(), genus)
            .map_err(VerifyError::Message)?;
        match message {
            Message::Event(event) => {
                push_or_coalesce_event(policy, &mut self.aid, &mut self.events, &event)?;
            }
            Message::Receipt(receipt) => {
                push_detached_receipt(
                    policy,
                    &mut self.receipts,
                    &mut self.receipt_counts,
                    *receipt,
                )?;
            }
            other => self.registry_events.push(policy, other, budget)?,
        }
        Ok(rest)
    }

    /// File the credential `input` opens with. Attachments after its body are skipped: its
    /// standing comes from the registry and key events.
    fn take_credential(
        &mut self,
        policy: VerificationPolicy,
        input: &'a [u8],
    ) -> Result<&'a [u8], VerifyError> {
        let limits = policy.frame_limits();
        let mut scanner = CesrStreamScanner::with_genus(limits.work, policy.genus()).into_eof();
        let (body, rest) = match scanner.scan(input) {
            FinalStep::Complete { frame, consumed } => frame
                .body()
                .and_then(|body| input.get(body))
                .zip(input.get(consumed.get()..))
                .ok_or(VerifyError::FrameSize)?,
            FinalStep::Exhausted => return Err(VerifyError::FrameSize),
            FinalStep::Malformed(reason) => {
                return Err(VerifyError::Message(MessageError::Scan(reason)));
            }
        };
        let credential = Acdc::deserialize(body, limits.json)
            .map_err(|source| VerifyError::CredentialWire(Box::new(source)))?;
        self.credentials.push(ServedCredential {
            raw: body,
            credential,
        });
        Ok(rest)
    }
}

/// The aliases `served` authorizes, if it is a standing designated aliases credential that the
/// AID issued and that lists `did_uri`.
fn authorized_aliases<'a>(
    policy: VerificationPolicy,
    did_uri: &DidWebsUri,
    served: &ServedCredential<'a>,
    evidence: &'a GraphEvidence<'a>,
) -> Option<Vec<String>> {
    let AcdcField::Said(schema) = served.credential.schema() else {
        return None;
    };
    let schema = schema.to_qb64();
    let designates_aliases = [
        DESIGNATED_ALIASES_PUBLIC_SCHEMA_SAID,
        DESIGNATED_ALIASES_PRIVATE_SCHEMA_SAID,
    ]
    .contains(&schema.as_str());
    if !designates_aliases || served.credential.issuer() != did_uri.aid() {
        return None;
    }
    let limits = policy.frame_limits().json;
    let aliases = listed_aliases(&served.credential, limits)
        .filter(|aliases| aliases.iter().any(|alias| alias == did_uri.as_str()))?;
    let graph = verify_alias_graph(policy, served.raw, evidence)?;
    check_known_structures(&CredentialIndex::new(&graph), limits)
        .ok()
        .map(|()| aliases)
}

fn listed_aliases(credential: &Acdc<'_>, limits: JsonLimits) -> Option<Vec<String>> {
    attributes_view(credential, limits)?
        .get_array("ids")?
        .iter()
        .map(|alias| alias.as_str().map(String::from))
        .collect()
}

fn verify_alias_graph<'a>(
    policy: VerificationPolicy,
    raw: &'a [u8],
    evidence: &'a GraphEvidence<'a>,
) -> Option<VerifiedCredentialGraph> {
    let sources = CredentialSources {
        root: raw,
        chain: &[],
        schemas: &[],
        openings: &[],
        custom_schema_policy: CustomSchemaPolicy::RejectUnknown,
    };
    let shape = GraphShape {
        registry: RegistryRequirement::Required,
        max_edges_per_credential: 0,
    };
    verify_graph(policy, &sources, evidence, &shape).ok()
}
