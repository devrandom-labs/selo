//! The six-verb IPEX credential exchange (`/ipex/{apply,offer,agree,grant,admit,spurn}`)
//! between one applicant and one issuer.
//!
//! [`IpexExchangeMachine`] adds signing, framing and crash recovery around
//! [`keri::IpexConversation`], which judges every message. An outbound message passes the
//! same judgment as an inbound one before it leaves, so a peer holding the same evidence
//! accepts whatever this machine returns.

use alloc::borrow::Cow;
use alloc::vec::Vec;

use bytes::{Bytes, BytesMut};
use cesr::Pather;
use cesr_stream::ParseError;
use cesr_stream::group::ControllerIdxSigs;
use cesr_stream::version::{CesrEncode, V1};
use keri::{
    BlindableGrantEvidence, CredentialProfile, IpexConversation, IpexDecisionError, IpexEvidence,
    IpexLimits, KeyState,
};
use keri_codec::{CodecError, Exn, JsonLimits, Serialize as _};
use keri_events::acdc::SadBlock;
use keri_events::{Identifier, Said};

use crate::CesrFrame;
use crate::custody::Signer;
use crate::error::FrameValidationError;
use crate::event_framing::parse_single_exchange_message;

pub use keri_codec::{
    AcdcBuilder, AcdcDisclosure, BlindableRegistryInceptionBuilder, BlindedStateUpdateBuilder,
    BoundStateUpdateBuilder, EdgeOperator, EdgeRule, IpexRoute, IssueBuilder,
    RegistryInceptionBuilder, RevokeBuilder, SectionDisclosure, SerializedAcdc,
    SerializedBlindableEvent, ThresholdCodec,
};

/// Judge whether `next` may follow `prior` in a two-party exchange, `None` being no exchange.
///
/// # Errors
/// Returns [`IpexMachineError::Closed`] after an admit or a spurn, and
/// [`IpexMachineError::InvalidTransition`] for any other route that may not follow.
pub const fn validate_ipex_route_transition(
    prior: Option<IpexRoute>,
    next: IpexRoute,
) -> Result<(), IpexMachineError> {
    match (prior, next) {
        (None, IpexRoute::Apply | IpexRoute::Offer | IpexRoute::Grant)
        | (Some(IpexRoute::Apply), IpexRoute::Offer | IpexRoute::Spurn)
        | (Some(IpexRoute::Offer), IpexRoute::Agree | IpexRoute::Spurn)
        | (Some(IpexRoute::Agree), IpexRoute::Grant | IpexRoute::Spurn)
        | (Some(IpexRoute::Grant), IpexRoute::Admit | IpexRoute::Spurn) => Ok(()),
        (Some(IpexRoute::Admit | IpexRoute::Spurn), _) => Err(IpexMachineError::Closed),
        _ => Err(IpexMachineError::InvalidTransition),
    }
}

/// Failure to open, advance or rehydrate an [`IpexExchangeMachine`].
///
/// Uses `#[repr(u8)]` so no payload's niche or alignment decides the discriminant, which Kani
/// 0.68 cannot lower at 128 bits.
#[derive(Debug, thiserror::Error)]
#[repr(u8)]
pub enum IpexMachineError {
    /// The route may not follow the last accepted one.
    #[error("invalid IPEX route transition")]
    InvalidTransition,
    /// The conversation was admitted or spurned.
    #[error("conversation is already closed (Admit or Spurn)")]
    Closed,
    /// It is the other participant's turn to send.
    #[error("outbound signer is not the expected turn participant")]
    WrongTurnParticipant,
    /// The exchange body could not be built.
    #[error("codec serialization or framing error: {0}")]
    Codec(#[source] CodecError),
    /// The message could not be framed, or a frame does not hold exactly one message.
    #[error("frame validation error: {0}")]
    Frame(#[source] FrameValidationError),
    /// The message contradicts the conversation or its evidence, or evidence is missing.
    #[error("IPEX verification rejected message: {0}")]
    Decision(#[source] IpexDecisionError),
    /// Custody could not sign, or its key is not one of the claimed signer's current keys.
    #[error("signing failed")]
    SigningFailed,
}

/// Contents of an outbound `/ipex/apply`.
#[derive(Clone, Copy, Debug)]
pub struct OutboundApplyDraft<'a> {
    /// Applicant sending the message.
    pub sender: &'a Identifier<'static>,
    /// Issuer asked for the credential.
    pub recipient: &'a Identifier<'static>,
    /// Schema of the requested credential.
    pub schema_said: &'a Said<'static>,
    /// JSON object of requested attribute values.
    pub attributes_json: &'a str,
    /// Text for the recipient.
    pub message: &'a str,
    /// Sending time, RFC 3339 with microseconds and offset.
    pub datetime: &'a str,
}

/// Contents of an outbound `/ipex/offer`.
#[derive(Clone, Copy, Debug)]
pub struct OutboundOfferDraft<'a> {
    /// Issuer sending the message.
    pub issuer: &'a Identifier<'static>,
    /// Applicant the credential is meant for.
    pub intended_holder: &'a Identifier<'static>,
    /// Offered credential, normally with undisclosed attributes.
    pub acdc_json: &'a str,
    /// Text for the recipient.
    pub message: &'a str,
    /// Sending time, RFC 3339 with microseconds and offset.
    pub datetime: &'a str,
}

/// Contents of an outbound `/ipex/grant`.
#[derive(Clone, Copy, Debug)]
pub struct OutboundGrantDraft<'a> {
    /// Issuer sending the message.
    pub issuer: &'a Identifier<'static>,
    /// Holder receiving the credential.
    pub recipient: &'a Identifier<'static>,
    /// Granted credential.
    pub acdc_json: &'a str,
    /// Issuance event (`iss` or `bis`) if a V1 registry governs the credential.
    pub v1_iss_json: Option<&'a str>,
    /// Update event (`bup` or `upd`) if a blindable registry governs the credential.
    pub blindable_iss_json: Option<&'a str>,
    /// Key event of the issuer that anchors the issuance.
    pub anchor_kel_event_json: Option<&'a str>,
    /// Text for the recipient.
    pub message: &'a str,
    /// Sending time, RFC 3339 with microseconds and offset.
    pub datetime: &'a str,
}

/// An exchange this participant opened, and the frame to send for it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StartedIpexExchange {
    /// Conversation as it stands once `frame` is sent.
    pub machine: IpexExchangeMachine,
    /// Signed opening message.
    pub frame: CesrFrame,
}

/// One two-party IPEX exchange, as either participant sees it.
///
/// A refused message leaves the machine unchanged.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IpexExchangeMachine {
    conversation: IpexConversation,
}

impl IpexExchangeMachine {
    /// Open from an inbound `/ipex/apply` frame.
    ///
    /// # Errors
    /// Returns [`IpexMachineError::Frame`] if `frame` is not one exchange message, or
    /// [`IpexMachineError::Decision`] if the application is refused.
    pub fn accept_apply(
        frame: &CesrFrame,
        sender_state: &KeyState<'_>,
        profile: &CredentialProfile<'_>,
        limits: JsonLimits,
    ) -> Result<Self, IpexMachineError> {
        let message = parse_single_exchange_message(frame.as_bytes(), limits)
            .map_err(IpexMachineError::Frame)?;
        let conversation =
            IpexConversation::begin_with_profile(&message, Some(sender_state), profile, limits)
                .map_err(IpexMachineError::Decision)?;
        Ok(Self { conversation })
    }

    /// Open from an inbound `/ipex/offer` or `/ipex/grant` that answers no application.
    ///
    /// # Errors
    /// Returns [`IpexMachineError::Frame`] if `frame` is not one exchange message, or
    /// [`IpexMachineError::Decision`] if the message is refused.
    pub fn accept_direct_opener(
        frame: &CesrFrame,
        intended_holder: &Identifier<'_>,
        evidence: &IpexEvidence<'_, '_>,
        blindable: Option<BlindableGrantEvidence<'_>>,
        profile: &CredentialProfile<'_>,
        limits: IpexLimits,
    ) -> Result<Self, IpexMachineError> {
        let message = parse_single_exchange_message(frame.as_bytes(), limits.json)
            .map_err(IpexMachineError::Frame)?;
        let conversation = IpexConversation::begin_direct_with_blindable(
            &message,
            intended_holder,
            evidence,
            blindable,
            profile,
            limits,
        )
        .map_err(IpexMachineError::Decision)?;
        Ok(Self { conversation })
    }

    /// Ingest any later inbound `/ipex/{offer,agree,grant,admit,spurn}` frame.
    ///
    /// # Errors
    /// Returns [`IpexMachineError::Frame`] if `frame` is not one exchange message, or
    /// [`IpexMachineError::Decision`] if the message is refused.
    pub fn ingest_inbound(
        &mut self,
        frame: &CesrFrame,
        evidence: &IpexEvidence<'_, '_>,
        blindable: Option<BlindableGrantEvidence<'_>>,
        limits: IpexLimits,
    ) -> Result<(), IpexMachineError> {
        let message = parse_single_exchange_message(frame.as_bytes(), limits.json)
            .map_err(IpexMachineError::Frame)?;
        self.conversation
            .ingest_with_blindable_mut(&message, evidence, blindable, limits)
            .map_err(IpexMachineError::Decision)
    }

    /// Rebuild a machine after a crash by replaying every accepted frame in order.
    ///
    /// Each frame needs the evidence it was first accepted with, at the same position in
    /// `step_evidences` and `step_blindables`. `intended_holder_if_direct` names the holder
    /// if the exchange opened with an offer or a grant.
    ///
    /// # Errors
    /// Returns [`IpexMachineError::Decision`] if there is no frame, a frame has no evidence
    /// or evidence no frame, or a frame is refused, and [`IpexMachineError::Frame`] if one is
    /// not one exchange message.
    pub fn rehydrate_from_frames(
        frames: &[CesrFrame],
        intended_holder_if_direct: Option<&Identifier<'_>>,
        step_evidences: &[IpexEvidence<'_, '_>],
        step_blindables: &[Option<BlindableGrantEvidence<'_>>],
        profile: &CredentialProfile<'_>,
        limits: IpexLimits,
    ) -> Result<Self, IpexMachineError> {
        let missing = IpexMachineError::Decision(IpexDecisionError::MissingConversation);
        if frames.len() != step_evidences.len() || frames.len() != step_blindables.len() {
            return Err(missing);
        }
        let mut steps = frames.iter().zip(step_evidences).zip(step_blindables);
        let Some(((opener, evidence), blindable)) = steps.next() else {
            return Err(missing);
        };
        let mut machine = Self::reopen(
            opener,
            intended_holder_if_direct,
            evidence,
            *blindable,
            profile,
            limits,
        )?;
        for ((frame, evidence), blindable) in steps {
            machine.ingest_inbound(frame, evidence, *blindable, limits)?;
        }
        Ok(machine)
    }

    fn reopen(
        opener: &CesrFrame,
        intended_holder_if_direct: Option<&Identifier<'_>>,
        evidence: &IpexEvidence<'_, '_>,
        blindable: Option<BlindableGrantEvidence<'_>>,
        profile: &CredentialProfile<'_>,
        limits: IpexLimits,
    ) -> Result<Self, IpexMachineError> {
        let message = parse_single_exchange_message(opener.as_bytes(), limits.json)
            .map_err(IpexMachineError::Frame)?;
        if IpexRoute::from_route(message.exn().route()) == Some(IpexRoute::Apply) {
            let sender_state = accepted_sender(evidence)?;
            return Self::accept_apply(opener, sender_state, profile, limits.json);
        }
        let intended_holder = intended_holder_if_direct.ok_or(IpexMachineError::Decision(
            IpexDecisionError::UnsupportedStart,
        ))?;
        Self::accept_direct_opener(
            opener,
            intended_holder,
            evidence,
            blindable,
            profile,
            limits,
        )
    }

    /// Open an exchange as the applicant by asking an issuer for a credential.
    ///
    /// # Errors
    /// Returns [`IpexMachineError`] if the message cannot be built, signed or framed, or if
    /// its recipient would refuse it.
    pub fn start_apply<S: Signer>(
        draft: &OutboundApplyDraft<'_>,
        signer: &S,
        sender_state: &KeyState<'_>,
        profile: &CredentialProfile<'_>,
        limits: JsonLimits,
    ) -> Result<StartedIpexExchange, IpexMachineError> {
        let exn = Exn::ipex_apply(
            draft.sender,
            draft.datetime,
            draft.message,
            draft.schema_said,
            &SadBlock::verbatim(Cow::Borrowed(draft.attributes_json)),
            draft.recipient,
        )
        .map_err(IpexMachineError::Codec)?;
        let frame = frame_exchange(&exn, signer, sender_state, &[])?;
        let machine = Self::accept_apply(&frame, sender_state, profile, limits)?;
        Ok(StartedIpexExchange { machine, frame })
    }

    /// Open an exchange as the issuer by offering a credential nobody applied for.
    ///
    /// # Errors
    /// Returns [`IpexMachineError`] if the message cannot be built, signed or framed, or if
    /// its recipient would refuse it.
    pub fn start_direct_offer<S: Signer>(
        draft: &OutboundOfferDraft<'_>,
        signer: &S,
        evidence: &IpexEvidence<'_, '_>,
        profile: &CredentialProfile<'_>,
        limits: IpexLimits,
    ) -> Result<StartedIpexExchange, IpexMachineError> {
        let frame = frame_offer(draft, None, signer, evidence, limits.json)?;
        let machine = Self::accept_direct_opener(
            &frame,
            draft.intended_holder,
            evidence,
            None,
            profile,
            limits,
        )?;
        Ok(StartedIpexExchange { machine, frame })
    }

    /// Open an exchange as the issuer by granting a credential nobody applied for.
    ///
    /// # Errors
    /// Returns [`IpexMachineError`] if the message cannot be built, signed or framed, or if
    /// its recipient would refuse it.
    pub fn start_direct_grant<S: Signer>(
        draft: &OutboundGrantDraft<'_>,
        signer: &S,
        evidence: &IpexEvidence<'_, '_>,
        blindable: Option<BlindableGrantEvidence<'_>>,
        profile: &CredentialProfile<'_>,
        limits: IpexLimits,
    ) -> Result<StartedIpexExchange, IpexMachineError> {
        let frame = frame_grant(draft, None, signer, evidence, limits.json)?;
        let machine = Self::accept_direct_opener(
            &frame,
            draft.recipient,
            evidence,
            blindable,
            profile,
            limits,
        )?;
        Ok(StartedIpexExchange { machine, frame })
    }

    /// Answer an application with an offer.
    ///
    /// # Errors
    /// Returns [`IpexMachineError`] if an offer may not follow, it is not the issuer's turn,
    /// the message cannot be built, signed or framed, or its recipient would refuse it.
    pub fn send_offer<S: Signer>(
        &mut self,
        draft: &OutboundOfferDraft<'_>,
        signer: &S,
        evidence: &IpexEvidence<'_, '_>,
        limits: IpexLimits,
    ) -> Result<CesrFrame, IpexMachineError> {
        self.check_turn(IpexRoute::Offer, draft.issuer)?;
        self.check_holder(draft.intended_holder)?;
        let frame = frame_offer(draft, Some(self.latest()), signer, evidence, limits.json)?;
        self.ingest_inbound(&frame, evidence, None, limits)?;
        Ok(frame)
    }

    /// Answer an agreement with the credential itself.
    ///
    /// # Errors
    /// Returns [`IpexMachineError`] if a grant may not follow, it is not the issuer's turn,
    /// the message cannot be built, signed or framed, or its recipient would refuse it.
    pub fn send_grant<S: Signer>(
        &mut self,
        draft: &OutboundGrantDraft<'_>,
        signer: &S,
        evidence: &IpexEvidence<'_, '_>,
        blindable: Option<BlindableGrantEvidence<'_>>,
        limits: IpexLimits,
    ) -> Result<CesrFrame, IpexMachineError> {
        self.check_turn(IpexRoute::Grant, draft.issuer)?;
        self.check_holder(draft.recipient)?;
        let frame = frame_grant(draft, Some(self.latest()), signer, evidence, limits.json)?;
        self.ingest_inbound(&frame, evidence, blindable, limits)?;
        Ok(frame)
    }

    /// Agree to the offered credential.
    ///
    /// # Errors
    /// Returns [`IpexMachineError`] if an agreement may not follow, it is not `sender`'s
    /// turn, or the message cannot be built, signed or framed.
    pub fn send_agree<S: Signer>(
        &mut self,
        sender: &Identifier<'static>,
        message: &str,
        datetime: &str,
        signer: &S,
        sender_state: &KeyState<'_>,
        limits: IpexLimits,
    ) -> Result<CesrFrame, IpexMachineError> {
        self.check_turn(IpexRoute::Agree, sender)?;
        let exn = Exn::ipex_agree(sender, datetime, message, Some(self.latest()))
            .map_err(IpexMachineError::Codec)?;
        self.send_reply(&exn, signer, sender_state, limits)
    }

    /// Admit the granted credential, which closes the exchange.
    ///
    /// # Errors
    /// Returns [`IpexMachineError`] if an admission may not follow, it is not `sender`'s
    /// turn, or the message cannot be built, signed or framed.
    pub fn send_admit<S: Signer>(
        &mut self,
        sender: &Identifier<'static>,
        message: &str,
        datetime: &str,
        signer: &S,
        sender_state: &KeyState<'_>,
        limits: IpexLimits,
    ) -> Result<CesrFrame, IpexMachineError> {
        self.check_turn(IpexRoute::Admit, sender)?;
        let exn = Exn::ipex_admit(sender, datetime, message, Some(self.latest()))
            .map_err(IpexMachineError::Codec)?;
        self.send_reply(&exn, signer, sender_state, limits)
    }

    /// Reject the last message, which closes the exchange.
    ///
    /// # Errors
    /// Returns [`IpexMachineError`] if the exchange is closed, it is not `sender`'s turn, or
    /// the message cannot be built, signed or framed.
    pub fn send_spurn<S: Signer>(
        &mut self,
        sender: &Identifier<'static>,
        message: &str,
        datetime: &str,
        signer: &S,
        sender_state: &KeyState<'_>,
        limits: IpexLimits,
    ) -> Result<CesrFrame, IpexMachineError> {
        self.check_turn(IpexRoute::Spurn, sender)?;
        let exn = Exn::ipex_spurn(sender, datetime, message, Some(self.latest()))
            .map_err(IpexMachineError::Codec)?;
        self.send_reply(&exn, signer, sender_state, limits)
    }

    /// The judged conversation.
    #[must_use]
    pub const fn conversation(&self) -> &IpexConversation {
        &self.conversation
    }

    /// SAID of the opening message, which identifies the exchange.
    #[must_use]
    pub const fn root(&self) -> &Said<'static> {
        self.conversation.root()
    }

    /// SAID of the last accepted message.
    #[must_use]
    pub const fn latest(&self) -> &Said<'static> {
        self.conversation.latest()
    }

    /// Route of the last accepted message.
    #[must_use]
    pub const fn route(&self) -> IpexRoute {
        self.conversation.route()
    }

    /// Applicant, or intended holder if the issuer opened the exchange.
    #[must_use]
    pub const fn applicant(&self) -> &Identifier<'static> {
        self.conversation.applicant()
    }

    /// Issuer of the credential.
    #[must_use]
    pub const fn issuer(&self) -> &Identifier<'static> {
        self.conversation.issuer()
    }

    /// Schema of the credential.
    #[must_use]
    pub const fn schema(&self) -> &Said<'static> {
        self.conversation.schema()
    }

    /// Credential offered, or granted if the exchange opened with a grant.
    #[must_use]
    pub const fn offered_credential(&self) -> Option<&Said<'static>> {
        self.conversation.offered_credential()
    }

    /// Sender of the last accepted message.
    #[must_use]
    pub const fn last_sender(&self) -> &Identifier<'static> {
        self.conversation.last_sender()
    }

    fn check_turn(&self, next: IpexRoute, sender: &Identifier<'_>) -> Result<(), IpexMachineError> {
        validate_ipex_route_transition(Some(self.route()), next)?;
        let expected = if self.last_sender() == self.applicant() {
            self.issuer()
        } else {
            self.applicant()
        };
        if sender == expected {
            Ok(())
        } else {
            Err(IpexMachineError::WrongTurnParticipant)
        }
    }

    fn check_holder(&self, holder: &Identifier<'_>) -> Result<(), IpexMachineError> {
        if holder == self.applicant() {
            Ok(())
        } else {
            Err(IpexMachineError::Decision(
                IpexDecisionError::WrongRecipient,
            ))
        }
    }

    /// Send a message that embeds no document.
    fn send_reply<S: Signer>(
        &mut self,
        exn: &Exn<'_>,
        signer: &S,
        sender_state: &KeyState<'_>,
        limits: IpexLimits,
    ) -> Result<CesrFrame, IpexMachineError> {
        let frame = frame_exchange(exn, signer, sender_state, &[])?;
        self.ingest_inbound(&frame, &IpexEvidence::sender(sender_state), None, limits)?;
        Ok(frame)
    }
}

/// The event by which a registry issues the granted credential.
enum GrantIssuance<'a> {
    V1(&'a str),
    Blindable(&'a str),
    Ungoverned,
}

impl<'a> GrantIssuance<'a> {
    /// Read the issuance out of `draft`. One credential cannot be under two registries.
    fn of(draft: &OutboundGrantDraft<'a>) -> Result<Self, IpexMachineError> {
        match (draft.v1_iss_json, draft.blindable_iss_json) {
            (Some(event), None) => Ok(Self::V1(event)),
            (None, Some(event)) => Ok(Self::Blindable(event)),
            (None, None) => Ok(Self::Ungoverned),
            (Some(_), Some(_)) => Err(IpexMachineError::Decision(
                IpexDecisionError::IssuanceMismatch,
            )),
        }
    }

    const fn event_json(&self) -> Option<&'a str> {
        match self {
            Self::V1(event) | Self::Blindable(event) => Some(*event),
            Self::Ungoverned => None,
        }
    }
}

/// The issuer's signature over one embedded document, addressed by the document's path.
struct EmbedProof {
    path: Pather<'static>,
    material: BytesMut,
}

impl EmbedProof {
    fn sign<S: Signer>(
        label: &str,
        document: &str,
        signer: &S,
        issuer_state: &KeyState<'_>,
    ) -> Result<Self, IpexMachineError> {
        let path = Pather::from_parts(&["e", label]).map_err(|source| {
            IpexMachineError::Frame(FrameValidationError::EmbedPath { source })
        })?;
        let signatures = sign_as_controller(signer, issuer_state, document.as_bytes())?;
        let mut material = BytesMut::new();
        CesrEncode::<V1>::encode_cesr(&signatures, &mut material).map_err(signature_group_error)?;
        Ok(Self { path, material })
    }
}

fn frame_offer<S: Signer>(
    draft: &OutboundOfferDraft<'_>,
    prior: Option<&Said<'_>>,
    signer: &S,
    evidence: &IpexEvidence<'_, '_>,
    limits: JsonLimits,
) -> Result<CesrFrame, IpexMachineError> {
    let sender_state = accepted_sender(evidence)?;
    let issuer_state = accepted_issuer(evidence)?;
    let exn = Exn::ipex_offer(
        draft.issuer,
        draft.datetime,
        draft.message,
        &SadBlock::verbatim(Cow::Borrowed(draft.acdc_json)),
        prior,
        limits,
    )
    .map_err(IpexMachineError::Codec)?;
    let proof = EmbedProof::sign("acdc", draft.acdc_json, signer, issuer_state)?;
    frame_exchange(&exn, signer, sender_state, &[proof])
}

fn frame_grant<S: Signer>(
    draft: &OutboundGrantDraft<'_>,
    prior: Option<&Said<'_>>,
    signer: &S,
    evidence: &IpexEvidence<'_, '_>,
    limits: JsonLimits,
) -> Result<CesrFrame, IpexMachineError> {
    let sender_state = accepted_sender(evidence)?;
    let issuer_state = accepted_issuer(evidence)?;
    let issuance = GrantIssuance::of(draft)?;
    let exn = build_grant(draft, &issuance, prior, limits)?;
    let mut proofs = Vec::from([EmbedProof::sign(
        "acdc",
        draft.acdc_json,
        signer,
        issuer_state,
    )?]);
    if let Some(event) = issuance.event_json() {
        proofs.push(EmbedProof::sign("iss", event, signer, issuer_state)?);
    }
    frame_exchange(&exn, signer, sender_state, &proofs)
}

fn build_grant(
    draft: &OutboundGrantDraft<'_>,
    issuance: &GrantIssuance<'_>,
    prior: Option<&Said<'_>>,
    limits: JsonLimits,
) -> Result<Exn<'static>, IpexMachineError> {
    let embed = |json| SadBlock::verbatim(Cow::Borrowed(json));
    let build = match issuance {
        GrantIssuance::V1(_) | GrantIssuance::Ungoverned => Exn::ipex_grant,
        GrantIssuance::Blindable(_) => Exn::ipex_grant_blindable,
    };
    build(
        draft.issuer,
        draft.datetime,
        draft.message,
        draft.recipient,
        &embed(draft.acdc_json),
        issuance.event_json().map(embed).as_ref(),
        draft.anchor_kel_event_json.map(embed).as_ref(),
        prior,
        limits,
    )
    .map_err(IpexMachineError::Codec)
}

/// Sign `exn` and frame it with the proofs of its embedded documents.
fn frame_exchange<S: Signer>(
    exn: &Exn<'_>,
    signer: &S,
    sender_state: &KeyState<'_>,
    proofs: &[EmbedProof],
) -> Result<CesrFrame, IpexMachineError> {
    let serialized = exn.serialize().map_err(IpexMachineError::Codec)?;
    let signatures = sign_as_controller(signer, sender_state, serialized.as_bytes())?;
    let pathed: Vec<(&Pather<'_>, &[u8])> = proofs
        .iter()
        .map(|proof| (&proof.path, proof.material.as_ref()))
        .collect();
    let raw = serialized
        .frame_v1_with_pathed(&signatures, &pathed)
        .map_err(|source| IpexMachineError::Frame(FrameValidationError::Framing { source }))?;
    CesrFrame::new(Bytes::from(raw)).map_err(IpexMachineError::Frame)
}

/// Sign `payload` at the position `signer`'s key holds in `state`.
fn sign_as_controller<S: Signer>(
    signer: &S,
    state: &KeyState<'_>,
    payload: &[u8],
) -> Result<ControllerIdxSigs, IpexMachineError> {
    let Ok(verifying_key) = signer.current_verifying_key() else {
        return Err(IpexMachineError::SigningFailed);
    };
    let index = state
        .keys()
        .iter()
        .position(|key| *key == verifying_key)
        .and_then(|position| u32::try_from(position).ok())
        .ok_or(IpexMachineError::SigningFailed)?;
    let Ok(signature) = signer.sign_indexed(payload, index, Some(index)) else {
        return Err(IpexMachineError::SigningFailed);
    };
    ControllerIdxSigs::from_indexed_signatures(core::slice::from_ref(&signature))
        .map_err(signature_group_error)
}

const fn signature_group_error(source: ParseError) -> IpexMachineError {
    IpexMachineError::Frame(FrameValidationError::SignatureGroup { source })
}

fn accepted_sender<'a, 'k>(
    evidence: &IpexEvidence<'a, 'k>,
) -> Result<&'a KeyState<'k>, IpexMachineError> {
    evidence.sender_state.ok_or(IpexMachineError::Decision(
        IpexDecisionError::MissingSenderState,
    ))
}

fn accepted_issuer<'a, 'k>(
    evidence: &IpexEvidence<'a, 'k>,
) -> Result<&'a KeyState<'k>, IpexMachineError> {
    evidence.issuer_state.ok_or(IpexMachineError::Decision(
        IpexDecisionError::MissingProofIssuer,
    ))
}

#[cfg(kani)]
mod kani_proofs {
    use super::{IpexMachineError, IpexRoute, validate_ipex_route_transition};

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum TransitionVerdict {
        Accepted,
        Closed,
        InvalidTransition,
        UnexpectedVariant,
    }

    fn any_ipex_route() -> IpexRoute {
        let tag: u8 = kani::any();
        kani::assume(tag < 6);
        match tag {
            0 => IpexRoute::Apply,
            1 => IpexRoute::Offer,
            2 => IpexRoute::Agree,
            3 => IpexRoute::Grant,
            4 => IpexRoute::Admit,
            _ => IpexRoute::Spurn,
        }
    }

    fn any_prior_route() -> Option<IpexRoute> {
        if kani::any() {
            Some(any_ipex_route())
        } else {
            None
        }
    }

    fn judge_transition(prior: Option<IpexRoute>, next: IpexRoute) -> TransitionVerdict {
        let outcome = validate_ipex_route_transition(prior, next);
        let verdict = match &outcome {
            Ok(()) => TransitionVerdict::Accepted,
            Err(IpexMachineError::Closed) => TransitionVerdict::Closed,
            Err(IpexMachineError::InvalidTransition) => TransitionVerdict::InvalidTransition,
            Err(_) => TransitionVerdict::UnexpectedVariant,
        };
        if verdict != TransitionVerdict::UnexpectedVariant {
            core::mem::forget(outcome);
        }
        verdict
    }

    #[kani::proof]
    fn proof_ipex_terminal_routes_are_absorbing() {
        let terminal = if kani::any() {
            IpexRoute::Admit
        } else {
            IpexRoute::Spurn
        };
        let next = any_ipex_route();
        assert_eq!(
            judge_transition(Some(terminal), next),
            TransitionVerdict::Closed
        );
    }

    #[kani::proof]
    fn proof_ipex_opener_route_soundness() {
        let next = any_ipex_route();
        let verdict = judge_transition(None, next);
        let legal_opener = matches!(next, IpexRoute::Apply | IpexRoute::Offer | IpexRoute::Grant);
        if legal_opener {
            assert_eq!(verdict, TransitionVerdict::Accepted);
        } else {
            assert_eq!(verdict, TransitionVerdict::InvalidTransition);
        }
    }

    #[kani::proof]
    fn proof_ipex_route_transition_table() {
        let prior = any_prior_route();
        let next = any_ipex_route();
        let verdict = judge_transition(prior, next);
        let legal_pair = matches!(
            (prior, next),
            (None, IpexRoute::Apply | IpexRoute::Offer | IpexRoute::Grant)
                | (Some(IpexRoute::Apply), IpexRoute::Offer | IpexRoute::Spurn)
                | (Some(IpexRoute::Offer), IpexRoute::Agree | IpexRoute::Spurn)
                | (Some(IpexRoute::Agree), IpexRoute::Grant | IpexRoute::Spurn)
                | (Some(IpexRoute::Grant), IpexRoute::Admit | IpexRoute::Spurn)
        );
        let expected = if legal_pair {
            TransitionVerdict::Accepted
        } else if matches!(prior, Some(IpexRoute::Admit | IpexRoute::Spurn)) {
            TransitionVerdict::Closed
        } else {
            TransitionVerdict::InvalidTransition
        };
        assert_eq!(verdict, expected);
    }
}
