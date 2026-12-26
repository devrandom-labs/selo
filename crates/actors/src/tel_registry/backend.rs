//! Runs each registry operation against the hosted aggregates, and commits submitted events.

use std::convert::Infallible;
use std::num::{NonZeroU32, NonZeroU64, NonZeroU128};

use bombay::actors::external::{Outcome, Service};
use bombay::durable::{
    CommandGeneration, CommandId, Decision, Entities, EntityError, EntityRef, EventCodec, Handled,
    Hosted, OrdinaryCommandId,
};
use bombay::ports::outbox::OutboxDraft;
use keri::RegistryState;
use mnesis::{Aggregate, Handle};
use mnesis_store::inbox::PolicyInbox;
use mnesis_store::{RawEventStore, SerdeFormat, Store as EventStore};
use selo_bombay::{TelCommittedRecord, TelFrameSubmission, TelIlk, TelRegistryRefusal};
use selo_core::{ControllerAid, EventSaid};
use selo_verify::VerifiedKel;

use super::{
    ResolveIssuerVerifiedKel, TelRegistryOperation, TelRegistryOperationKind, TelRegistryOutcome,
    TelRegistrySettlement, TelSubmissionAnswer,
};
use crate::backend_call::asked;
use crate::cbor::{Cbor, KelCborCodec};
use crate::store_fault::StoreFault;
use crate::tel_entities::{
    AdvanceBlindableRegistry, ChargeRegistryCreation, CommitCredentialFrame,
    CredentialStatusEntity, CredentialStatusState, HostedRegistryState, HostedTelRegistry,
    InceptTelRegistry, IndexCredentialFrame, IssuerTelQuotaEntity, IssuerTelQuotaId,
    OfferedTelEvent, TelCredentialAggregateId, TelRegistryAggregateId, TelRegistryEntity,
    TelRegistryState, anchor_stands, verified_inception,
};
use crate::topic_outbox::revocation_announcement;
use crate::witness_quorum::WitnessTailStatus;

/// Domain of the command identities under which credential frames are listed.
const INDEX_COMMAND_DOMAIN: &[u8] = b"selo-tel-index-v1";

/// The hosted aggregates and lookups serving every operation of [`crate::TelRegistryIngress`].
///
/// Each aggregate must be hosted under its own stream family constant: a range read
/// addresses the registry's stream in `events` by [`crate::TEL_REGISTRY_STREAM_FAMILY`].
#[derive(Debug)]
pub struct TelRegistryBackend<Store, KeyStates>
where
    Store: PolicyInbox + 'static,
{
    /// Hosted per-issuer registry quotas.
    pub quotas: Entities<IssuerTelQuotaEntity, Store, KelCborCodec>,
    /// Hosted per-credential logs.
    pub credentials: Entities<CredentialStatusEntity, Store, KelCborCodec>,
    /// Hosted registries.
    pub registries: Entities<TelRegistryEntity, Store, KelCborCodec>,
    /// The event store the aggregates are hosted on, read directly for ranges.
    pub events: EventStore<Store>,
    /// Looks issuers' key event logs up.
    pub key_states: KeyStates,
    /// Most registries this hub hosts for one issuer.
    pub max_registries_per_issuer: NonZeroU32,
}

impl<Store, KeyStates> Clone for TelRegistryBackend<Store, KeyStates>
where
    Store: PolicyInbox + 'static,
    KeyStates: Clone,
{
    fn clone(&self) -> Self {
        Self {
            quotas: self.quotas.clone(),
            credentials: self.credentials.clone(),
            registries: self.registries.clone(),
            events: self.events.clone(),
            key_states: self.key_states.clone(),
            max_registries_per_issuer: self.max_registries_per_issuer,
        }
    }
}

impl<Store, KeyStates> Service<TelRegistryOperation, Infallible>
    for TelRegistryBackend<Store, KeyStates>
where
    Store: PolicyInbox + RawEventStore + Send + Sync + 'static,
    KeyStates: Service<ResolveIssuerVerifiedKel, StoreFault> + Clone + 'static,
{
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    async fn run(
        mut backend: Self,
        operation: TelRegistryOperation,
    ) -> Outcome<TelRegistryOperation, Infallible> {
        let outcome = match operation.kind {
            TelRegistryOperationKind::Submit(submission) => {
                TelRegistryOutcome::Submitted(Box::new(backend.submit(&submission).await))
            }
            TelRegistryOperationKind::QueryStatus(query) => {
                TelRegistryOutcome::StatusRead(Box::new(backend.status(&query).await))
            }
            TelRegistryOperationKind::QueryRange(query) => {
                TelRegistryOutcome::RangeRead(backend.range(&query).await)
            }
        };
        Outcome::Completed(TelRegistrySettlement {
            ticket: operation.ticket,
            outcome,
        })
    }
}

impl<Store, KeyStates> TelRegistryBackend<Store, KeyStates>
where
    Store: PolicyInbox + RawEventStore + Send + Sync + 'static,
    KeyStates: Service<ResolveIssuerVerifiedKel, StoreFault> + Clone + 'static,
{
    async fn submit(&mut self, submission: &TelFrameSubmission) -> TelSubmissionAnswer {
        let offered = OfferedTelEvent::parse(&submission.tel_frame)?;
        match offered.stated.ilk {
            TelIlk::Vcp => self.host_registry(submission).await,
            TelIlk::Rip => self.open_blindable(submission, &offered).await,
            TelIlk::Iss | TelIlk::Rev => self.commit_credential(submission, &offered).await,
            TelIlk::Upd | TelIlk::Bup => self.advance_blindable(submission, &offered).await,
            TelIlk::Bis | TelIlk::Brv => Err(TelRegistryRefusal::UnsupportedTelIlk),
        }
    }

    /// The log of `issuer`, provided its witnesses hold no event past it.
    ///
    /// A caller that also reads committed state reads it first, so that a key event sealing that
    /// state had already been looked up once. This copy may still be behind that one: a key
    /// event missing from it was not necessarily recovered from.
    pub(super) async fn issuer_kel(
        &mut self,
        issuer: &ControllerAid,
    ) -> Result<Box<VerifiedKel>, TelRegistryRefusal> {
        let lookup = ResolveIssuerVerifiedKel {
            issuer: issuer.clone(),
        };
        match asked(&mut self.key_states, lookup).await {
            Outcome::Completed(Some(resolved))
                if resolved.tail_status == WitnessTailStatus::Clean =>
            {
                Ok(Box::new(resolved.verified))
            }
            Outcome::Completed(_) => Err(TelRegistryRefusal::UnanchoredOrPendingKel),
            Outcome::Rejected { .. } | Outcome::Uncertain { .. } => {
                Err(TelRegistryRefusal::Unavailable)
            }
        }
    }

    pub(super) async fn hosted_registry(
        &mut self,
        registry_said: &EventSaid,
    ) -> Result<HostedTelRegistry, TelRegistryRefusal> {
        match self.registry_state(registry_said).await? {
            TelRegistryState::Hosted(hosted) => Ok(*hosted),
            TelRegistryState::Absent => Err(TelRegistryRefusal::NotFound),
        }
    }

    async fn registry_state(
        &mut self,
        registry_said: &EventSaid,
    ) -> Result<TelRegistryState, TelRegistryRefusal> {
        self.registry(registry_said)
            .state()
            .await
            .map_err(|_unread| TelRegistryRefusal::Unavailable)
    }

    pub(super) fn registry(
        &self,
        registry_said: &EventSaid,
    ) -> EntityRef<TelRegistryEntity, Store, KelCborCodec> {
        self.registries
            .get(TelRegistryAggregateId::from(registry_said.clone()))
    }

    pub(super) fn credential(
        &self,
        registry_said: &EventSaid,
        credential_said: &EventSaid,
    ) -> EntityRef<CredentialStatusEntity, Store, KelCborCodec> {
        self.credentials.get(TelCredentialAggregateId::new(
            registry_said.clone(),
            credential_said.clone(),
        ))
    }

    /// Host the blindable registry `offered` opens, or take a hosted one back to it.
    ///
    /// A hosted registry goes back once its issuer recovered from the key event sealing its
    /// latest event, but not from the one sealing its inception. An inception that has to be
    /// sealed again is hosted again instead.
    async fn open_blindable(
        &mut self,
        submission: &TelFrameSubmission,
        offered: &OfferedTelEvent<'_>,
    ) -> TelSubmissionAnswer {
        let standing = self.registry_state(&offered.stated.registry_said).await?;
        if let TelRegistryState::Hosted(hosted) = &standing {
            let issuer_kel = self.issuer_kel(&submission.issuer).await?;
            let goes_back = !anchor_stands(&hosted.head().anchor, &issuer_kel)
                && anchor_stands(&hosted.inception().anchor, &issuer_kel);
            if goes_back {
                return self
                    .advance_from(&standing, submission, offered, issuer_kel)
                    .await;
            }
            return self.host_registry_with_kel(submission, issuer_kel).await;
        }
        self.host_registry(submission).await
    }

    /// Host the registry `submission` opens, looking its issuer's log up first.
    async fn host_registry(&mut self, submission: &TelFrameSubmission) -> TelSubmissionAnswer {
        let issuer_kel = self.issuer_kel(&submission.issuer).await?;
        self.host_registry_with_kel(submission, issuer_kel).await
    }

    /// Host the registry `submission` opens under `issuer_kel`, its issuer's log.
    ///
    /// The inception is verified before the quota is charged, so a frame nobody sealed uses
    /// up none of its named issuer's quota.
    async fn host_registry_with_kel(
        &mut self,
        submission: &TelFrameSubmission,
        issuer_kel: Box<VerifiedKel>,
    ) -> TelSubmissionAnswer {
        let inception = verified_inception(submission, &issuer_kel)?;
        let registry_said = &inception.registry_said;
        let charge = ChargeRegistryCreation {
            registry_said: registry_said.clone(),
            max_registries_per_issuer: self.max_registries_per_issuer,
        };
        committed(
            &self
                .quotas
                .get(IssuerTelQuotaId::from(submission.issuer.clone())),
            charge,
            &[],
            |quota| quota.registries().contains(registry_said).then_some(()),
        )
        .await?;
        let command = InceptTelRegistry {
            submission: submission.clone(),
            issuer_kel: issuer_kel.clone(),
        };
        committed(
            &self.registry(registry_said),
            command,
            &[],
            |state| match state {
                TelRegistryState::Hosted(hosted)
                    if anchor_stands(&hosted.inception().anchor, &issuer_kel) =>
                {
                    Some(hosted.inception().clone())
                }
                TelRegistryState::Hosted(_) | TelRegistryState::Absent => None,
            },
        )
        .await
    }

    /// Commit a credential's own event, then list it on its registry's stream.
    ///
    /// The two are separate commits. A hub stopped between them lists the event when it is
    /// submitted again: every submission offers all the credential's events for listing, and
    /// each is listed under an identity of its own, so none is listed twice.
    async fn commit_credential(
        &mut self,
        submission: &TelFrameSubmission,
        offered: &OfferedTelEvent<'_>,
    ) -> TelSubmissionAnswer {
        let stated = &offered.stated;
        let hosted = self.hosted_registry(&stated.registry_said).await?;
        let credential = self.credential(&stated.registry_said, &stated.subject_said);
        let standing = credential
            .state()
            .await
            .map_err(|_unread| TelRegistryRefusal::Unavailable)?;
        let issuer_kel = self.issuer_kel(&submission.issuer).await?;
        let registry = v1_registry(&hosted, &issuer_kel)?;
        let repeats = credential_record(&standing, offered).is_some()
            && committed_records(&standing)
                .all(|record| anchor_stands(&record.anchor, &issuer_kel));
        let announcements = if repeats {
            Vec::new()
        } else {
            revocation_announcement(submission, offered, &stated.subject_said)?
        };
        let command = CommitCredentialFrame {
            submission: submission.clone(),
            issuer_kel,
            registry,
        };
        let standing = committed(&credential, command, &announcements, |state| {
            (repeats || *state != standing)
                .then(|| credential_record(state, offered))
                .flatten()
                .map(|_held| state.clone())
        })
        .await?;
        for listed in committed_records(&standing) {
            self.list_on_registry(listed)
                .await
                .map_err(|_unlisted| TelRegistryRefusal::CommitUncertain)?;
        }
        credential_record(&standing, offered)
            .cloned()
            .ok_or(TelRegistryRefusal::Unavailable)
    }

    async fn list_on_registry(
        &mut self,
        record: &TelCommittedRecord,
    ) -> Result<(), TelRegistryRefusal> {
        let registry = self.registry(&record.registry_said);
        let command_id = index_command_id(record)?;
        let payload = Cbor
            .serialize(record)
            .map_err(|_unwritten| TelRegistryRefusal::Unavailable)?;
        let command = IndexCredentialFrame {
            credential_said: record.subject_said.clone(),
            record: Box::new(record.clone()),
        };
        match registry.handle_with_id(command_id, &payload, command).await {
            Ok(
                Handled::Decided(Decision::Changed(_) | Decision::NoOp(_)) | Handled::Recorded(_),
            ) => Ok(()),
            Ok(Handled::Decided(Decision::Rejected(refusal))) => Err(refusal),
            Err(EntityError::Uncertain { command, .. }) => {
                match registry.recover(command, &payload).await {
                    Ok(Some(_recorded)) => Ok(()),
                    Ok(None) | Err(_) => Err(TelRegistryRefusal::CommitUncertain),
                }
            }
            Err(_unlisted) => Err(TelRegistryRefusal::Unavailable),
        }
    }

    /// Move the blindable registry `offered` names to it.
    async fn advance_blindable(
        &mut self,
        submission: &TelFrameSubmission,
        offered: &OfferedTelEvent<'_>,
    ) -> TelSubmissionAnswer {
        let standing = self.registry_state(&offered.stated.registry_said).await?;
        let issuer_kel = self.issuer_kel(&submission.issuer).await?;
        self.advance_from(&standing, submission, offered, issuer_kel)
            .await
    }

    /// Move the blindable registry `offered` names, read as `standing`, to it.
    ///
    /// If the issuer recovered from the key event sealing the registry's latest event, the
    /// registry continues from the last one that still stands.
    async fn advance_from(
        &mut self,
        standing: &TelRegistryState,
        submission: &TelFrameSubmission,
        offered: &OfferedTelEvent<'_>,
        issuer_kel: Box<VerifiedKel>,
    ) -> TelSubmissionAnswer {
        let registry = self.registry(&offered.stated.registry_said);
        let TelRegistryState::Hosted(hosted) = standing else {
            return Err(TelRegistryRefusal::RollbackOrFork);
        };
        let head = hosted.head();
        // Against the log of anyone but the registry's issuer no event stands: that is no
        // reason to read the stream.
        if hosted.issuer() != &submission.issuer {
            return Err(TelRegistryRefusal::InvalidTelFrame);
        }
        let stands = anchor_stands(&head.anchor, &issuer_kel);
        let recovery_base = if stands {
            None
        } else {
            self.recovery_base(&head.registry_said, &issuer_kel).await?
        };
        let surviving = if stands {
            Some(head)
        } else {
            recovery_base.as_deref().map(|base| &base.surviving)
        };
        let changes = match surviving.filter(|recorded| offered.is_recorded_by(recorded)) {
            Some(recorded) => offered.opens_further(recorded)?,
            None => true,
        };
        let announcements = if changes {
            let subject = offered.stated.disclosed.first();
            let subject = subject.unwrap_or(&offered.stated.registry_said);
            revocation_announcement(submission, offered, subject)?
        } else {
            Vec::new()
        };
        let command = AdvanceBlindableRegistry {
            submission: submission.clone(),
            issuer_kel: issuer_kel.clone(),
            expected_head_said: recovery_base.is_some().then(|| head.tel_event_said.clone()),
            recovery_base,
        };
        committed(&registry, command, &announcements, |state| {
            head_record(state, offered, &issuer_kel).cloned()
        })
        .await
    }
}

/// Run `command` on `entity`, and return what `held` finds of it in the state it leaves.
///
/// A call that ends without an answer may still have committed, or have lost to a repeat of
/// itself. The state then settles it.
async fn committed<Entity, Store, Command, Held>(
    entity: &EntityRef<Entity, Store, KelCborCodec>,
    command: Command,
    announcements: &[OutboxDraft],
    held: impl Fn(&Entity::State) -> Option<Held> + Send + Sync,
) -> Result<Held, TelRegistryRefusal>
where
    Entity: Hosted + Aggregate<Error = TelRegistryRefusal> + Handle<Command>,
    Store: PolicyInbox + 'static,
    KelCborCodec: EventCodec<Entity>,
    Command: Send + 'static,
{
    let unsettled = match entity.handle_with_outbox(command, announcements).await {
        Ok(Decision::Changed(state) | Decision::NoOp(state)) => {
            return held(&state).ok_or(TelRegistryRefusal::Unavailable);
        }
        Ok(Decision::Rejected(refusal)) => return Err(refusal),
        Err(EntityError::Uncertain { command, .. }) => {
            // The receipt names no record, so the state read below answers either way: a repeat
            // of this call may have committed the event even when this one did not.
            drop(
                entity
                    .recover_with_outbox(command, &[], announcements)
                    .await,
            );
            TelRegistryRefusal::CommitUncertain
        }
        Err(
            EntityError::Busy
            | EntityError::Allocation(_)
            | EntityError::Refused(_)
            | EntityError::ActivationIdsExhausted
            | EntityError::DispatchIdsExhausted
            | EntityError::Declined
            | EntityError::Interrupted(_),
        ) => TelRegistryRefusal::Unavailable,
        Err(_unresolved) => TelRegistryRefusal::CommitUncertain,
    };
    match entity.state().await {
        Ok(state) => held(&state).ok_or(unsettled),
        Err(_unread) => Err(unsettled),
    }
}

/// The verified state of `hosted`, if it is a registry of per-credential logs.
fn v1_registry(
    hosted: &HostedTelRegistry,
    issuer_kel: &VerifiedKel,
) -> Result<Box<RegistryState>, TelRegistryRefusal> {
    if hosted.head().ilk != TelIlk::Vcp {
        return Err(TelRegistryRefusal::InvalidTelFrame);
    }
    match hosted.verified_state(issuer_kel)? {
        HostedRegistryState::V1(registry) => Ok(Box::new(registry)),
        HostedRegistryState::Blindable(_) => Err(TelRegistryRefusal::InvalidTelFrame),
    }
}

/// The committed events of one credential, in the order they were committed.
fn committed_records(
    standing: &CredentialStatusState,
) -> impl Iterator<Item = &TelCommittedRecord> + Send {
    let (issuance, revocation) = match standing {
        CredentialStatusState::Unissued => (None, None),
        CredentialStatusState::Issued { issuance } => (Some(issuance), None),
        CredentialStatusState::Revoked {
            issuance,
            revocation,
        } => (Some(issuance), Some(revocation)),
    };
    issuance.into_iter().chain(revocation).map(AsRef::as_ref)
}

fn credential_record<'s>(
    standing: &'s CredentialStatusState,
    offered: &OfferedTelEvent<'_>,
) -> Option<&'s TelCommittedRecord> {
    committed_records(standing).find(|record| offered.is_recorded_by(record))
}

/// The latest event of `standing`, if it is `offered`, still stands under `issuer_kel`, and is
/// opened at least as far as `offered` opens it.
fn head_record<'s>(
    standing: &'s TelRegistryState,
    offered: &OfferedTelEvent<'_>,
    issuer_kel: &VerifiedKel,
) -> Option<&'s TelCommittedRecord> {
    match standing {
        TelRegistryState::Hosted(hosted) => Some(hosted.head()).filter(|head| {
            offered.is_recorded_by(head)
                && anchor_stands(&head.anchor, issuer_kel)
                && offered.opens_further(head) == Ok(false)
        }),
        TelRegistryState::Absent => None,
    }
}

/// The identity under which `record` is listed on its registry's stream, the same each time.
///
/// An event sealed again after its issuer recovered is another listing.
fn index_command_id(record: &TelCommittedRecord) -> Result<OrdinaryCommandId, TelRegistryRefusal> {
    let mut hasher = blake3::Hasher::new();
    hasher
        .update(INDEX_COMMAND_DOMAIN)
        .update(record.registry_said.to_qb64().as_bytes())
        .update(record.subject_said.to_qb64().as_bytes())
        .update(&record.tel_sn.to_be_bytes())
        .update(record.tel_event_said.to_qb64().as_bytes())
        .update(&record.anchor.sn.value().to_be_bytes())
        .update(record.anchor.event_said.to_qb64().as_bytes());
    let mut leading = [0_u8; size_of::<u128>()];
    hasher.finalize_xof().fill(&mut leading);
    let discriminator = OrdinaryCommandId::clear_reserved_bit(u128::from_be_bytes(leading));
    NonZeroU128::new(discriminator)
        .map(|discriminator| CommandId::new(CommandGeneration::new(NonZeroU64::MIN), discriminator))
        .and_then(|command| OrdinaryCommandId::try_from(command).ok())
        .ok_or(TelRegistryRefusal::Unavailable)
}
