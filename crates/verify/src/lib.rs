//! Pure, stateless KERI KEL, delegation, superseding recovery, receipt, and signed
//! exchange envelope verifier.
//!
//! `selo-verify` is `#![no_std]` (`alloc`-capable and `wasm32`-ready) with
//! zero runtime, networking, async executor, or database dependencies.
#![no_std]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

pub mod authorization_chain;
mod blindable_registry;
mod blinded_opening;
pub mod caveat;
#[cfg(kani)]
mod caveat_kani;
mod contest;
mod credential_graph;
mod credential_registry;
pub mod delegation;
mod delegation_chain;
mod designated_aliases_rules;
mod did_document;
mod did_verification_method;
pub mod did_webs;
pub mod dossier;
pub mod envelope;
pub mod error;
mod event_authentication;
mod event_coordinate;
mod governing_witnesses;
pub mod kel;
mod kel_bundle;
mod kel_stream;
mod known_schemas;
mod prior_state;
mod qualified_text;
pub mod receipt;
mod routed;
mod signature_budget;
mod stream_bounds;
mod tel_ledger;
mod trusted_roots;

use alloc::boxed::Box;

use bytes::Bytes;
use cesr::core::version::CesrVersion;
use cesr_stream::FrameWorkLimits;
use keri::{
    AuthenticatedLogsQuery, BlindableRegistryState, CredentialState, DiscoveryVerdict,
    KeyStateSnapshot, KramAcceptance, RegistryState, ReplyVersion,
};
use keri_codec::{CesrFrameLimits, JsonLimits, MostCompactForm, ParsedCesrFrame};

pub use authorization_chain::{
    AcdcVerifyError, AuthorizationPresentation, CustomSchemaPolicy, MAX_EDGES_PER_ACDC,
    VerifiedAuthorizationChain,
};
pub use blinded_opening::{VerifiedBlidOpening, verified_attached_openings};
pub use caveat::{
    AttenuationViolation, AudienceScope, AudienceSet, AuthorizationQuery, CaveatCore,
    CaveatDecodeError, CaveatDenial, CaveatSet, CeilingSet, CeilingSpend, MAX_CAVEAT_AUDIENCES,
    MAX_CAVEAT_CEILINGS, MAX_CAVEAT_PREFIXES, NumericCeiling, OpBitmask, PrefixRelation, PrefixSet,
    ResourcePrefix, ResourceScope, verify_edge_attenuation,
};
pub use contest::RecoveryVerdict;
pub use delegation_chain::VerifiedDelegationChain;
pub use designated_aliases_rules::{
    AlteredDesignatedAliasesRules, DesignatedAliasesClause, DesignatedAliasesRules,
};
pub use did_verification_method::{VerificationMethodError, render_verification_methods};
pub use did_webs::{
    DidLifecycleStatus, DidWebsPathPolicy, DidWebsUri, DidWebsVerifyError, VerifiedDidWebsBundle,
};
pub use dossier::{
    DossierDerivative, DossierHorizon, DossierOutcome, DossierPresentation, DossierVerifyError,
    EvidentumFreshnessRule, IndeterminateReason, VerifiedDossier,
};
pub use envelope::VerifiedEnvelope;
pub use error::{BlindedOpeningError, RequestFramingError, VerifyError, WitnessCoupleError};
pub use event_coordinate::EventCoordinate;
pub use kel::{VerifiedEvent, VerifiedKel};
pub use keri::UtcTimestamp;
pub use keri_codec::EdgeOperator;
pub use known_schemas::{
    AUTHORITY_SCHEMA_SAIDS, DESIGNATED_ALIASES_PRIVATE_SCHEMA_SAID,
    DESIGNATED_ALIASES_PUBLIC_SCHEMA_SAID, GLEIF_ECR_AUTH_SCHEMA_SAID, GLEIF_ECR_SCHEMA_SAID,
    GLEIF_IXBRL_ATTESTATION_SCHEMA_SAID, GLEIF_LEGAL_ENTITY_SCHEMA_SAID,
    GLEIF_OOR_AUTH_SCHEMA_SAID, GLEIF_OOR_SCHEMA_SAID, GLEIF_QVI_SCHEMA_SAID,
    SELO_CAPABILITY_GRANT_SCHEMA_SAID, SELO_IDP_BRIDGE_ATTESTATION_SCHEMA_SAID,
    SELO_OAUTH_CLIENT_SCHEMA_SAID, SELO_ORG_ROLE_SCHEMA_SAID, SELO_ORGANIZATION_SCHEMA_SAID,
};
pub use prior_state::{ControllerAuthenticatedFrame, SameSnFrameVerdict, ServedFrameSlot};
pub use receipt::{VerifiedReceipt, WitnessReceiptSet};
pub use routed::{
    EndpointRoleAuthorization, EndpointRoleClaim, EndpointRoleStanding, ReplyEvidence,
    TimelinessEvidence,
};
pub use tel_ledger::{REVOKED_STATE, opens_blindable_tel_frame};
pub use trusted_roots::{GLEIF_EXTERNAL_ROOT_AID, GLEIF_INTERNAL_ROOT_AID, TrustedRootSet};

/// Maximum bounded signed KERI frame size (`1 MiB`) enforced at untrusted wire boundaries.
pub const MAX_WIRE_FRAME_BYTES: usize = 1_048_576;

/// Default maximum distinct logical events accepted in one KEL stream.
pub const DEFAULT_MAX_STREAM_EVENTS: usize = 4_096;

/// Default maximum raw CESR frames (events, coalesced shares, and receipts) accepted in one stream.
pub const DEFAULT_MAX_STREAM_FRAMES: usize = 8_192;

/// Default maximum delegation chain depth accepted by [`Verifier::verify_signed_message`]
/// and [`Verifier::verify_same_sn_contest`].
pub const DEFAULT_MAX_DELEGATION_DEPTH: usize = 8;

/// Default cumulative cryptographic signature verification budget per verifier call.
pub const DEFAULT_MAX_SIGNATURE_VERIFICATIONS: usize = 16_384;

/// Default bounded CESR framing and canonical JSON work limits for one frame.
pub const DEFAULT_CESR_FRAME_LIMITS: CesrFrameLimits = CesrFrameLimits::new(
    FrameWorkLimits {
        max_body_bytes: 1_048_576,
        max_attachment_bytes: 1_048_576,
        max_attachment_groups: 64,
        max_signatures: 128,
        max_nesting_depth: 8,
    },
    JsonLimits::new(1024, 32),
);

/// Policy applied when verifying KERI streams, detached receipts, and signed envelopes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerificationPolicy {
    frame_limits: CesrFrameLimits,
    genus: CesrVersion,
    min_witnesses: u32,
    max_stream_events: usize,
    max_stream_frames: usize,
    max_delegation_depth: usize,
    max_signature_verifications: usize,
}

impl VerificationPolicy {
    /// Standard verification policy: bounded 1 MiB frames, CESR genus 1.00 attachment
    /// counters, and zero extra witness floor.
    #[must_use]
    pub const fn standard() -> Self {
        Self {
            frame_limits: DEFAULT_CESR_FRAME_LIMITS,
            genus: CesrVersion::V1,
            min_witnesses: 0,
            max_stream_events: DEFAULT_MAX_STREAM_EVENTS,
            max_stream_frames: DEFAULT_MAX_STREAM_FRAMES,
            max_delegation_depth: DEFAULT_MAX_DELEGATION_DEPTH,
            max_signature_verifications: DEFAULT_MAX_SIGNATURE_VERIFICATIONS,
        }
    }

    /// Policy for the GLEIF vLEI ecosystem: every event needs at least three witnesses, and a
    /// delegation chain may be eight identifiers deep.
    #[must_use]
    pub const fn gleif_vlei() -> Self {
        Self::standard().min_witnesses(3).max_delegation_depth(8)
    }

    /// Configured CESR framing and canonical JSON work limits for one frame.
    #[must_use]
    pub const fn frame_limits(self) -> CesrFrameLimits {
        self.frame_limits
    }

    /// Override the CESR framing and canonical JSON work limits for one frame.
    #[must_use]
    pub const fn with_frame_limits(mut self, frame_limits: CesrFrameLimits) -> Self {
        self.frame_limits = frame_limits;
        self
    }

    /// CESR genus whose code table counts every frame's attachment groups.
    #[must_use]
    pub const fn genus(self) -> CesrVersion {
        self.genus
    }

    /// Count attachment groups under `genus`'s code table.
    ///
    /// The genus is a property of the stream, not of an event: a KERI 1.0 or
    /// KERI 2.00 body verifies under either genus, but attachments framed in
    /// one genus do not parse under the other.
    #[must_use]
    pub const fn with_genus(mut self, genus: CesrVersion) -> Self {
        self.genus = genus;
        self
    }

    /// Require at least `count` distinct witnesses (`toad` floor) on every verified event.
    #[must_use]
    pub const fn min_witnesses(mut self, count: u32) -> Self {
        self.min_witnesses = count;
        self
    }

    /// Minimum required distinct witnesses (`toad` floor).
    #[must_use]
    pub const fn min_witness_count(self) -> u32 {
        self.min_witnesses
    }

    /// Set the maximum distinct logical events accepted per stream (clamped to `>= 1`).
    #[must_use]
    pub const fn max_stream_events(mut self, limit: usize) -> Self {
        self.max_stream_events = if limit == 0 { 1 } else { limit };
        self
    }

    /// Configured maximum distinct logical events per stream.
    #[must_use]
    pub const fn max_stream_event_count(self) -> usize {
        self.max_stream_events
    }

    /// Set the maximum raw CESR frames accepted per stream (clamped to `>= 1`).
    #[must_use]
    pub const fn max_stream_frames(mut self, limit: usize) -> Self {
        self.max_stream_frames = if limit == 0 { 1 } else { limit };
        self
    }

    /// Configured maximum raw CESR frames per stream.
    #[must_use]
    pub const fn max_stream_frame_count(self) -> usize {
        self.max_stream_frames
    }

    /// Set the maximum delegation chain depth (clamped to `>= 1`).
    #[must_use]
    pub const fn max_delegation_depth(mut self, depth: usize) -> Self {
        self.max_delegation_depth = if depth == 0 { 1 } else { depth };
        self
    }

    /// Configured maximum delegation chain depth.
    #[must_use]
    pub const fn max_delegation_depth_limit(self) -> usize {
        self.max_delegation_depth
    }

    /// Set the cumulative cryptographic signature verification budget per call (clamped to `>= 1`).
    #[must_use]
    pub const fn max_signature_verifications(mut self, limit: usize) -> Self {
        self.max_signature_verifications = if limit == 0 { 1 } else { limit };
        self
    }

    /// Configured cumulative cryptographic signature verification budget per call.
    #[must_use]
    pub const fn max_signature_verification_count(self) -> usize {
        self.max_signature_verifications
    }
}

/// Stateless KERI verifier configured with a [`VerificationPolicy`].
#[derive(Clone, Copy, Debug)]
pub struct Verifier {
    policy: VerificationPolicy,
}

impl Verifier {
    /// Construct a verifier enforcing `policy`.
    #[must_use]
    pub const fn new(policy: VerificationPolicy) -> Self {
        Self { policy }
    }

    /// Return the active [`VerificationPolicy`].
    #[must_use]
    pub const fn policy(&self) -> VerificationPolicy {
        self.policy
    }

    /// Parse and cryptographically verify one standalone (non-delegated) CESR KEL stream.
    ///
    /// Supports split multisig/witness event frames, interleaved detached `rct` receipts,
    /// and Rule A superseding recovery rotations.
    ///
    /// # Errors
    /// Returns [`VerifyError`] if parsing, framing, signature verification, pre-rotation
    /// commitment opening, witness quorum, policy checks, or duplicity checks fail.
    pub fn verify_kel_stream(&self, stream: &[u8]) -> Result<VerifiedKel, VerifyError> {
        kel::verify_single_kel_stream(self.policy, stream, None)
    }

    /// Parse and cryptographically verify one delegated CESR KEL stream (`dip`/`drt`)
    /// anchored in an already-verified `delegator` KEL.
    ///
    /// Enforces `delegator` witness policy, K4 rule order (`DoNotDelegate` checked before
    /// seal lookup), and Rules A, B1, and B2 superseding recovery against active delegator
    /// anchors. Use [`Self::verify_same_sn_contest`] for Rule B3 and multi-level Rule C
    /// contests across delegator recoveries.
    ///
    /// # Errors
    /// Returns [`VerifyError`] if delegation policy, seal anchoring, cryptographic
    /// authentication, witness quorum, or recovery checks fail.
    pub fn verify_delegated_kel_stream(
        &self,
        stream: &[u8],
        delegator: &VerifiedKel,
    ) -> Result<VerifiedKel, VerifyError> {
        kel::verify_single_kel_stream(self.policy, stream, Some(delegator))
    }

    /// Name the delegator events the current signing authority of `delegate` rests on,
    /// given the verified log of every delegator between it and an undelegated root
    /// (`delegator_chain`, ordered nearest delegator -> root).
    ///
    /// Every hop is judged against the delegator log supplied here, which may be later
    /// than the one the log below it was verified against: the delegator must be the
    /// identifier that log names, must allow delegation, and must still hold an event
    /// anchoring that log's latest delegated establishment event. No signature is checked
    /// again.
    ///
    /// # Errors
    /// - [`VerifyError::DelegationDepthExceeded`] if `delegator_chain` is longer than the
    ///   policy's maximum delegation depth.
    /// - [`VerifyError::InsufficientWitnessPolicy`] if `delegate` or a delegator was
    ///   verified under a witness threshold below the policy floor.
    /// - [`VerifyError::Rejected`] with a [`keri::DelegationError`]: `DelegatorUnknown` if
    ///   `delegate`, or a log that is given a delegator, is not delegated;
    ///   `EvidenceRequired` if the chain ends at a delegated identifier;
    ///   `DelegatorMismatch` if a log is not that of the delegator named below it;
    ///   `Denied` if a delegator forbids delegation; `SealNotFound` if a delegator holds no
    ///   event anchoring the latest delegated establishment event below it.
    pub fn verify_delegation_chain(
        &self,
        delegate: &VerifiedKel,
        delegator_chain: &[&VerifiedKel],
    ) -> Result<VerifiedDelegationChain, VerifyError> {
        delegation_chain::verify_delegation_chain(self.policy, delegate, delegator_chain)
    }

    /// Cryptographically verify a single detached `rct` receipt frame against `event`.
    ///
    /// Verifies `-B` witness indexed signatures (`Witnessing::receipt`) and `-C`
    /// non-transferable receipt couples (`cesr::crypto::verify`, promoting governing
    /// witnesses via `Witnessing::witness_index`). Rejects `-F` transferable receipts
    /// with `ReceiptError::EvidenceRequired`; use [`Self::verify_detached_receipt_with_endorsers`]
    /// when supplying endorser KELs.
    ///
    /// # Errors
    /// Returns [`VerifyError`] if framing, trailing bytes, coordinate binding, signature
    /// verification, or endorser evidence fails.
    pub fn verify_detached_receipt(
        &self,
        event: &VerifiedEvent,
        receipt_frame: &[u8],
    ) -> Result<VerifiedReceipt, VerifyError> {
        receipt::verify_standalone_receipt(self.policy, event, receipt_frame, &[])
    }

    /// Cryptographically verify a single detached `rct` receipt frame against `event`,
    /// resolving `-F` transferable endorsements against verified `endorsers` KELs.
    ///
    /// Enforces `self.policy` witness floor and each endorser's historical establishment
    /// signing threshold (`Authority::verify`).
    ///
    /// # Errors
    /// Returns [`VerifyError`] if framing, trailing bytes, coordinate binding, signature
    /// verification, witness policy, or endorser threshold checks fail.
    pub fn verify_detached_receipt_with_endorsers(
        &self,
        event: &VerifiedEvent,
        receipt_frame: &[u8],
        endorsers: &[&VerifiedKel],
    ) -> Result<VerifiedReceipt, VerifyError> {
        receipt::verify_standalone_receipt(self.policy, event, receipt_frame, endorsers)
    }

    /// Judge an authenticated single-frame same-sn candidate event against `kel` and
    /// verified ancestor delegator KELs (`delegator_chain`, ordered nearest delegator -> root).
    ///
    /// Supports Rules A, B1, B2, B3, and multi-level Rule C purely over verified KEL material.
    /// Returns `Supersedes` only after full `ingest`/`ingest_delegated` succeeds on the
    /// rewound snapshot, and returns `Duplicitous` only after historical controller-signature
    /// authentication succeeds.
    ///
    /// # Errors
    /// Returns [`VerifyError`] if framing, trailing bytes, policy bounds, contest evidence,
    /// or cryptographic authentication fails.
    pub fn verify_same_sn_contest(
        &self,
        kel: &VerifiedKel,
        candidate_frame: &[u8],
        delegator_chain: &[&VerifiedKel],
    ) -> Result<RecoveryVerdict, VerifyError> {
        contest::verify_same_sn_contest_frame(self.policy, kel, candidate_frame, delegator_chain)
    }

    /// Parse `raw` as exactly one signed key-event frame, sharing the buffer.
    ///
    /// The result is the canonical parsed envelope: parsing happens once and the
    /// frame is then passed by reference to every later check.
    ///
    /// # Errors
    /// Returns [`VerifyError::Frame`] if `raw` is empty, exceeds the policy's
    /// frame work limits, is not a key event, or holds bytes beyond one frame.
    pub fn parse_event_frame(&self, raw: Bytes) -> Result<ParsedCesrFrame, VerifyError> {
        ParsedCesrFrame::parse_with_genus(raw, self.policy.frame_limits(), self.policy.genus())
            .map_err(|source| VerifyError::Frame(Box::new(source)))
    }

    /// Authenticate `frame`'s controller signatures against `prior`, the accepted
    /// key state immediately before it.
    ///
    /// Applies the controller half of `keri::KeyState::ingest` in its order:
    /// transferability, event kind, succession (`i`, `s`, `p`), authority
    /// well-formedness, then signatures and, for rotations, the opening of the
    /// prior next-key commitment. Witness receipts and delegator anchoring are
    /// not required, so a success proves the controller signed the event, not
    /// that the event is accepted into the KEL.
    ///
    /// # Errors
    /// Returns [`VerifyError::Rejected`] with the upstream rejection if any
    /// check fails, or [`VerifyError::SignatureVerificationLimitExceeded`] if
    /// the frame carries more signatures than the policy budget.
    pub fn verify_against_prior_key_state(
        &self,
        prior: &KeyStateSnapshot,
        frame: &ParsedCesrFrame,
    ) -> Result<ControllerAuthenticatedFrame, VerifyError> {
        prior_state::verify_frame_against_prior_state(self.policy, prior, frame)
    }

    /// Discriminate two frames served for the same successor position of `prior`:
    /// controller duplicity, superseding recovery, or a party serving a frame
    /// that fails controller authentication.
    ///
    /// Delegator anchoring is not checked. On a delegated `prior`, a delegated
    /// rotation that would supersede the other frame yields
    /// [`SameSnFrameVerdict::DelegationEvidenceRequired`], never
    /// [`SameSnFrameVerdict::Supersedes`].
    ///
    /// # Errors
    /// Returns [`VerifyError::SignatureVerificationLimitExceeded`] if the two
    /// frames together exceed the policy budget, or
    /// [`VerifyError::ContestEvidence`] if upstream contest judgment rejects
    /// the pair as inconsistent evidence.
    pub fn discriminate_same_sn_frames(
        &self,
        prior: &KeyStateSnapshot,
        first: &ParsedCesrFrame,
        second: &ParsedCesrFrame,
    ) -> Result<SameSnFrameVerdict, VerifyError> {
        prior_state::discriminate_served_frames(self.policy, prior, first, second)
    }

    /// Verify one ACDC's SAID under the most-compact algorithm and return its
    /// most compact form.
    ///
    /// Every disclosure of one credential — fully expanded, fully compact, or
    /// any selective mix of expanded and compacted sections — verifies to the
    /// same SAID, and every expanded block must hash to the SAID it claims.
    /// Schema validation, issuer authorization, and chained credentials are
    /// not checked here.
    ///
    /// # Errors
    /// Returns [`VerifyError::FrameSize`] if `acdc` is empty or longer than the
    /// policy's body bound, and [`VerifyError::CredentialWire`] if it is not
    /// canonical or any claimed SAID does not match.
    pub fn verify_acdc_said(&self, acdc: &[u8]) -> Result<MostCompactForm, VerifyError> {
        stream_bounds::check_body_size(self.policy, acdc)?;
        MostCompactForm::verify_acdc(acdc, self.policy.frame_limits().json)
            .map_err(|source| VerifyError::CredentialWire(Box::new(source)))
    }

    /// Seed a blindable registry from its inception (`rip`) body, sealed by an
    /// event of the verified `issuer` log.
    ///
    /// # Errors
    /// Returns [`VerifyError::InsufficientWitnessPolicy`] if `issuer` was
    /// verified under a witness floor below this verifier's,
    /// [`VerifyError::FrameSize`] or [`VerifyError::RegistryWire`] if
    /// `registry_event` is not one bounded, SAID-verified registry event, and
    /// [`VerifyError::BlindableRegistry`] if it is not an inception, `issuer`
    /// holds no event sealing it, or the sealing log is not the declared issuer's.
    pub fn incept_blindable_registry(
        &self,
        registry_event: &[u8],
        issuer: &VerifiedKel,
    ) -> Result<BlindableRegistryState, VerifyError> {
        blindable_registry::incept(self.policy, registry_event, issuer)
    }

    /// Fold one blinded (`bup`) or disclosed (`upd`) update body into
    /// `registry`, sealed by an event of the verified `issuer` log. `registry`
    /// is unchanged; the successor state is returned.
    ///
    /// A blinded head is opened with
    /// [`BlindableRegistryState::reveal`](keri::BlindableRegistryState::reveal).
    ///
    /// # Errors
    /// Returns the body errors of [`Self::incept_blindable_registry`], and
    /// [`VerifyError::BlindableRegistry`] if the update names another registry,
    /// is stale, skips a sequence number, does not chain to the head, or is
    /// not sealed by the issuer.
    pub fn advance_blindable_registry(
        &self,
        registry: &BlindableRegistryState,
        registry_event: &[u8],
        issuer: &VerifiedKel,
    ) -> Result<BlindableRegistryState, VerifyError> {
        blindable_registry::advance(self.policy, registry, registry_event, issuer)
    }

    /// Seed a transaction event log registry from its signed inception (`vcp`)
    /// message, authorized by the event of the verified `issuer` log that the
    /// message's `-G` source couple names.
    ///
    /// # Errors
    /// Returns [`VerifyError::InsufficientWitnessPolicy`] if `issuer` was
    /// verified under a witness floor below this verifier's,
    /// [`VerifyError::FrameSize`], [`VerifyError::CredentialRegistryWire`]
    /// or [`VerifyError::TrailingBytes`] if `signed_inception` is not exactly
    /// one bounded, SAID-verified registry message, and
    /// [`VerifyError::CredentialRegistry`] if it is not an inception, `issuer`
    /// is not the declared issuer's log, the log does not reach the source
    /// coordinate, or the event there does not solely seal this inception.
    pub fn incept_credential_registry(
        &self,
        signed_inception: &[u8],
        issuer: &VerifiedKel,
    ) -> Result<RegistryState, VerifyError> {
        credential_registry::incept(self.policy, signed_inception, issuer)
    }

    /// Accept a credential's signed issuance (`iss`) message into `registry`,
    /// authorized by the verified `issuer` log.
    ///
    /// # Errors
    /// Returns the message errors of [`Self::incept_credential_registry`], and
    /// [`VerifyError::CredentialRegistry`] if the issuance names another
    /// registry, is not at sequence number 0, or is not sealed by the issuer.
    pub fn issue_credential(
        &self,
        registry: &RegistryState,
        signed_issuance: &[u8],
        issuer: &VerifiedKel,
    ) -> Result<CredentialState, VerifyError> {
        credential_registry::issue(self.policy, registry, signed_issuance, issuer)
    }

    /// Fold a signed revocation (`rev`) message onto `credential`, authorized
    /// by the verified `issuer` log. `credential` is unchanged; the revoked
    /// state is returned.
    ///
    /// # Errors
    /// Returns the message errors of [`Self::incept_credential_registry`], and
    /// [`VerifyError::CredentialRegistry`] if the revocation names another
    /// registry or credential, is out of order, does not chain to the
    /// issuance, or is not sealed by the issuer.
    pub fn revoke_credential(
        &self,
        registry: &RegistryState,
        credential: &CredentialState,
        signed_revocation: &[u8],
        issuer: &VerifiedKel,
    ) -> Result<CredentialState, VerifyError> {
        credential_registry::revoke(self.policy, registry, credential, signed_revocation, issuer)
    }

    /// Judge one signed discovery reply (`rpy`) under the BADA rules: the signer
    /// is the route's owner and, for a KERI 2.00 body, its named sender; the
    /// signature verifies against the signer's historical key state; and the
    /// reply is strictly newer than `evidence.previous`.
    ///
    /// An OOBI reply is [`DiscoveryVerdict::UntrustedHint`] whatever it carries.
    /// The returned [`ReplyVersion`] is the replay marker
    /// the caller persists when it accepts the reply.
    ///
    /// # Errors
    /// Returns [`VerifyError::FrameSize`], [`VerifyError::RoutedWire`], or
    /// [`VerifyError::TrailingBytes`] if `signed_reply` is not exactly one
    /// bounded routed message, [`VerifyError::SignatureVerificationLimitExceeded`]
    /// if it attaches more signatures than the policy budget, and
    /// [`VerifyError::Discovery`] with the upstream rejection otherwise.
    pub fn judge_discovery_reply(
        &self,
        signed_reply: &[u8],
        evidence: ReplyEvidence<'_>,
    ) -> Result<DiscoveryVerdict, VerifyError> {
        routed::judge_reply(self.policy, signed_reply, evidence)
    }

    /// Judge one signed endpoint-role reply (`/end/role/add` or `/end/role/cut`) under the
    /// BADA rules of [`Self::judge_discovery_reply`] and return what it states: which
    /// controller grants which endpoint which role, or takes it back.
    ///
    /// `historical_signer` is the controller's key state as of the establishment event the
    /// reply is signed under. `previous` is asked once, with what the reply claims before
    /// it is authenticated, for the version last accepted for that controller, role and
    /// endpoint; the reply must be strictly newer than it.
    ///
    /// # Errors
    /// Returns the framing errors of [`Self::judge_discovery_reply`],
    /// [`VerifyError::EndpointRoleWire`] if the route's payload does not decode,
    /// [`VerifyError::Discovery`] with `UnsupportedRoute` for a reply on any other route,
    /// and [`VerifyError::Discovery`] with the upstream rejection otherwise.
    pub fn judge_endpoint_role_reply<P>(
        &self,
        signed_reply: &[u8],
        historical_signer: Option<&KeyStateSnapshot>,
        previous: P,
    ) -> Result<EndpointRoleAuthorization, VerifyError>
    where
        P: FnOnce(&EndpointRoleClaim<'_>) -> Option<ReplyVersion>,
    {
        routed::judge_endpoint_role(self.policy, signed_reply, historical_signer, previous)
    }

    /// Authenticate one signed `/logs` query (`qry`) against its signer's
    /// historical key state and expose the requester and requested log.
    ///
    /// # Errors
    /// Returns the framing errors of [`Self::judge_discovery_reply`], and
    /// [`VerifyError::Discovery`] if the route is not `/logs`, the signer
    /// state is absent or inconsistent, or the signature does not verify.
    pub fn authenticate_logs_query(
        &self,
        signed_query: &[u8],
        historical_signer: Option<&KeyStateSnapshot>,
    ) -> Result<AuthenticatedLogsQuery, VerifyError> {
        routed::authenticate_query(self.policy, signed_query, historical_signer)
    }

    /// Judge one signed KERI 2.00 routed request for KRAM timeliness: its
    /// datetime lies inside the sender's lag window around `evidence.now`, is
    /// strictly newer than `evidence.cached`, and the attached signatures
    /// satisfy the sender's current signing threshold.
    ///
    /// The clock and the replay cache belong to the caller; the returned
    /// [`KramAcceptance`] is what the caller caches when it accepts.
    ///
    /// # Errors
    /// Returns the framing errors of [`Self::judge_discovery_reply`],
    /// [`VerifyError::RequestFraming`] if the message does not name one
    /// transferable signing sender or its signer group names an establishment
    /// event other than the last one of `evidence.sender_state`, and
    /// [`VerifyError::Timeliness`] with the upstream rejection otherwise.
    pub fn judge_request_timeliness(
        &self,
        signed_request: &[u8],
        evidence: TimelinessEvidence<'_>,
    ) -> Result<KramAcceptance, VerifyError> {
        routed::judge_timeliness(self.policy, signed_request, evidence)
    }

    /// Verify `kel_stream` (either a single-AID KEL or a delegator-first multi-AID delegation
    /// chain bounded by `max_delegation_depth`) and authenticate one canonical signed `exn`
    /// message envelope against the signer's verified terminal key state (HLD §8.1).
    ///
    /// # Trust Scope
    ///
    /// Because verification is stateless, KEL completeness and freshness belong to the caller:
    /// compare [`VerifiedEnvelope::signer_snapshot`] against durable or witness-attested state
    /// to reject envelopes signed under keys from a truncated historical KEL.
    ///
    /// # Errors
    /// Returns [`VerifyError`] if KEL verification, delegation chain validation, envelope
    /// parsing, trailing-byte checks, pathed-attachment refusal, sender matching, or
    /// signature verification fails.
    pub fn verify_signed_message(
        &self,
        kel_stream: &[u8],
        signed_envelope: &[u8],
    ) -> Result<VerifiedEnvelope, VerifyError> {
        envelope::verify_signed_message_with_stream(self.policy, kel_stream, signed_envelope)
    }

    /// Authenticate one canonical signed `exn` message envelope against an already-verified
    /// `kel` (non-delegated or delegated), re-checking `self.policy.min_witness_count()`.
    ///
    /// # Errors
    /// Returns [`VerifyError`] if witness policy, framing, trailing bytes, pathed-attachment
    /// refusal, sender matching, or signature verification fails.
    pub fn verify_signed_message_against(
        &self,
        kel: &VerifiedKel,
        signed_envelope: &[u8],
    ) -> Result<VerifiedEnvelope, VerifyError> {
        envelope::verify_signed_message_against_kel(self.policy, kel, signed_envelope)
    }

    /// Verify that `presentation` proves authority resting on its trusted roots at
    /// `eval_unix_s`, under one signature budget for the whole presentation.
    ///
    /// Every authority edge is followed to a credential whose issuer is trusted, every
    /// credential on the way must narrow the caveats above it, and none may be revoked in the
    /// registry events presented. A registry update about one of them that its issuer's log
    /// seals but the presentation leaves out is refused; that the logs themselves are current
    /// is the caller's to establish.
    ///
    /// The result says whose authority the presented credential rests on, not that it suffices
    /// for a request: see [`VerifiedAuthorizationChain`].
    ///
    /// # Errors
    /// Returns [`AcdcVerifyError`] naming the first check that failed.
    pub fn verify_authorization_chain(
        &self,
        presentation: &AuthorizationPresentation<'_>,
        eval_unix_s: u64,
    ) -> Result<VerifiedAuthorizationChain, AcdcVerifyError> {
        authorization_chain::verify(self.policy, presentation, eval_unix_s)
    }

    /// Verify a `ToIP` dossier and all the evidence it gathers as of `horizon`, under one
    /// signature budget for the whole presentation.
    ///
    /// The datetimes compared with `horizon` are the ones the issuers declared; a key event
    /// log proves their order, not their truth. As with
    /// [`Self::verify_authorization_chain`], the key event logs are taken to be current. A
    /// derivative `exn` may use any route; application profiles say which ones they accept.
    ///
    /// # Errors
    /// Returns [`DossierVerifyError`] if any part is invalid. Evidence that is merely absent,
    /// such as a registry update an issuer's log seals but the presentation leaves out, gives [`DossierOutcome::Indeterminate`].
    pub fn verify_dossier(
        &self,
        presentation: &DossierPresentation<'_>,
        horizon: DossierHorizon,
    ) -> Result<DossierOutcome, DossierVerifyError> {
        dossier::verify(self.policy, presentation, horizon)
    }

    /// Verify `did_json_bytes`, a DID document or a resolution result around one, against the
    /// key events, registry events and designated aliases credentials in `keri_cesr_frames`.
    ///
    /// `delegator_kel` is the verified log of the AID's delegator, if it has one. The
    /// document's `controller`, if stated, must be the DID itself, and its `alsoKnownAs` may
    /// name only designated aliases.
    ///
    /// Of `didDocumentMetadata`, the members `deactivated`, `versionId`, `equivalentId`,
    /// `canonicalId` and `keriThreshold` are checked where present. Any other metadata member,
    /// and the document's `service`, is **unverified**: the web origin can write what it likes
    /// there, so a relying party must not take it for a statement of the controller.
    ///
    /// # Errors
    /// Returns [`DidWebsVerifyError`] if the frames do not verify, belong to another AID, or
    /// hold no standing credential listing `did_uri`, or if the document contradicts the log.
    pub fn verify_did_webs_bundle(
        &self,
        did_uri: &DidWebsUri,
        did_json_bytes: &[u8],
        keri_cesr_frames: &[&[u8]],
        delegator_kel: Option<&VerifiedKel>,
    ) -> Result<VerifiedDidWebsBundle, DidWebsVerifyError> {
        did_webs::verify(
            self.policy,
            did_uri,
            did_json_bytes,
            keri_cesr_frames,
            delegator_kel,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delegation::{CoordinateSlice, SealMatchVerdict, seal_matches_coordinate};
    use crate::kel::check_sequential_sn;
    use crate::receipt::{WitnessThresholdVerdict, check_witness_thresholds};
    use crate::signature_budget::SignatureBudgetExceeded;
    use crate::stream_bounds::FrameLimitExceeded;
    use core::mem::needs_drop;
    use keri::{Rejection, StructuralError};

    #[test]
    fn policy_clamps_zero_bounds_to_one() {
        let policy = VerificationPolicy::standard()
            .max_stream_events(0)
            .max_stream_frames(0)
            .max_delegation_depth(0)
            .max_signature_verifications(0);
        assert_eq!(policy.max_stream_event_count(), 1);
        assert_eq!(policy.max_stream_frame_count(), 1);
        assert_eq!(policy.max_delegation_depth_limit(), 1);
        assert_eq!(policy.max_signature_verification_count(), 1);
    }

    #[test]
    fn sequential_sn_check_enforces_strict_monotonicity_and_overflow() {
        assert_eq!(check_sequential_sn(0, 1).ok(), Some(1));
        assert_eq!(check_sequential_sn(41, 42).ok(), Some(42));
        assert!(matches!(
            check_sequential_sn(0, 2),
            Err(Rejection::OutOfOrder {
                expected: 1,
                actual: 2
            })
        ));
        assert!(matches!(
            check_sequential_sn(5, 5),
            Err(Rejection::OutOfOrder {
                expected: 6,
                actual: 5
            })
        ));
        assert!(matches!(
            check_sequential_sn(u128::MAX, u128::MAX),
            Err(Rejection::Structural(
                StructuralError::SequenceNumberOverflow
            ))
        ));
    }

    #[test]
    fn witness_threshold_math_enforces_both_toad_and_policy_floor() {
        assert_eq!(
            check_witness_thresholds(2, 2, 2),
            WitnessThresholdVerdict::Satisfied
        );
        assert_eq!(
            check_witness_thresholds(1, 2, 1),
            WitnessThresholdVerdict::BelowGoverningToad {
                valid: 1,
                required: 2
            }
        );
        assert_eq!(
            check_witness_thresholds(2, 1, 2),
            WitnessThresholdVerdict::BelowPolicyMinimum
        );
        assert_eq!(
            check_witness_thresholds(0, 0, 0),
            WitnessThresholdVerdict::Satisfied
        );
        // Raising governing_toad from 2 to 3 satisfies policy_min=3 when 5 witnesses verified.
        assert_eq!(
            check_witness_thresholds(5, 2, 3),
            WitnessThresholdVerdict::BelowPolicyMinimum
        );
        assert_eq!(
            check_witness_thresholds(5, 3, 3),
            WitnessThresholdVerdict::Satisfied
        );
    }

    #[test]
    fn seal_coordinate_matcher_requires_exact_triple_match() {
        let target = CoordinateSlice {
            aid_code: "E",
            aid_raw: b"aid-bytes",
            sn: 3,
            said_code: "E",
            said_raw: b"said-bytes",
        };
        assert_eq!(
            seal_matches_coordinate(target, target),
            SealMatchVerdict::Matched
        );
        let wrong_sn = CoordinateSlice { sn: 4, ..target };
        assert_eq!(
            seal_matches_coordinate(wrong_sn, target),
            SealMatchVerdict::NotMatched
        );
        let wrong_said = CoordinateSlice {
            said_raw: b"other-said",
            ..target
        };
        assert_eq!(
            seal_matches_coordinate(wrong_said, target),
            SealMatchVerdict::NotMatched
        );
        let wrong_code = CoordinateSlice {
            aid_code: "D",
            ..target
        };
        assert_eq!(
            seal_matches_coordinate(wrong_code, target),
            SealMatchVerdict::NotMatched
        );
    }

    #[test]
    fn empty_inputs_fail_with_frame_size() {
        let verifier = Verifier::new(VerificationPolicy::standard());
        assert!(matches!(
            verifier.verify_kel_stream(&[]),
            Err(VerifyError::FrameSize)
        ));
        assert!(matches!(
            verifier.verify_signed_message(&[], &[]),
            Err(VerifyError::FrameSize)
        ));
    }

    #[test]
    fn kani_proof_return_types_have_no_drop_glue_and_preserve_limits() {
        assert!(!needs_drop::<Rejection>());
        assert!(!needs_drop::<FrameLimitExceeded>());
        assert!(!needs_drop::<SignatureBudgetExceeded>());
        assert!(!needs_drop::<WitnessThresholdVerdict>());
        assert!(!needs_drop::<SealMatchVerdict>());
        assert!(!needs_drop::<VerificationPolicy>());

        assert!(matches!(
            VerifyError::from(FrameLimitExceeded { limit: 7 }),
            VerifyError::FrameLimitExceeded { limit: 7 }
        ));
        assert!(matches!(
            VerifyError::from(SignatureBudgetExceeded { limit: 9 }),
            VerifyError::SignatureVerificationLimitExceeded { limit: 9 }
        ));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::VerificationPolicy;

    #[kani::proof]
    fn proof_verification_policy_bounds_nonzero() {
        let min_wit: u32 = kani::any();
        let events: usize = kani::any();
        let frames: usize = kani::any();
        let depth: usize = kani::any();
        let sigs: usize = kani::any();

        let policy = VerificationPolicy::standard()
            .min_witnesses(min_wit)
            .max_stream_events(events)
            .max_stream_frames(frames)
            .max_delegation_depth(depth)
            .max_signature_verifications(sigs);

        assert_eq!(policy.min_witness_count(), min_wit);
        assert!(policy.max_stream_event_count() >= 1);
        assert!(policy.max_stream_frame_count() >= 1);
        assert!(policy.max_delegation_depth_limit() >= 1);
        assert!(policy.max_signature_verification_count() >= 1);
        assert_eq!(
            policy.max_stream_event_count(),
            if events == 0 { 1 } else { events }
        );
        assert_eq!(
            policy.max_stream_frame_count(),
            if frames == 0 { 1 } else { frames }
        );
        assert_eq!(
            policy.max_delegation_depth_limit(),
            if depth == 0 { 1 } else { depth }
        );
        assert_eq!(
            policy.max_signature_verification_count(),
            if sigs == 0 { 1 } else { sigs }
        );
    }
}
