//! What a gateway asks of a hub: the frames and envelopes it submits, and one drive of every
//! gateway service a single hub hosts, whichever store the hub is over.

#![allow(
    dead_code,
    reason = "each test binary takes the part of these fixtures it needs"
)]

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::future::{Future, ready};
use std::num::NonZeroU64;
use std::slice;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bombay::actors::external::{Outcome, Service};
use bombay::ports::identity::{
    CallContext, CallerSession, OperationPermission, PrincipalAid, RuntimeSessionId,
};
use bombay::prelude::{ActorRef, VirtualActors};
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, NoncerCode};
use cesr::core::primitives::Noncer;
use cesr::crypto::digest;
use keri::CredentialProfile;
use keri_events::{
    ConfigTrait, Issue, RegistryInception, RegistryInceptionFields, Revoke, Said, TelEvent, Toad,
};
use selo_actors::{
    DeviceMailboxActor, MailboxEnqueueAnswer, MailboxOwnerRefusal, OAuthGrantIngress,
    ResolveDeviceController, StoreFault, TelRegistryIngress, WitnessIngress,
};
use selo_bombay::{
    ConsumeParRpcRequest, EnqueueDisposition, ExternalMailboxEnqueue, ExternalSenderProof,
    MailboxCursor, MailboxEnqueue, MailboxFetch, MailboxFetchLimit, MailboxSeq,
    OAuthGrantRpcRefusal, RelayRefusal, StageParRpcRequest, TelCommittedRecord, TelFrameSubmission,
    TelIlk, TelRegistryRefusal, TelStatusQuery, WitnessAck,
};
use selo_core::{
    AcdcBuilder, AcdcDisclosure, CesrFrame, CommandSaid, ControllerAid, ControllerLedger,
    DeviceNodeAid, EnvelopeSaid, EventSaid, InceptionConfig, InfraNodeAid, IpexExchangeMachine,
    IssueBuilder, OutboundApplyDraft, RegistryInceptionBuilder, RevokeBuilder, SenderAid,
    SoftwareCustody, incept, stage_v1_tel_event,
};
use selo_store_conformance::mailbox_envelope_from;
use selo_verify::{
    DEFAULT_CESR_FRAME_LIMITS, SELO_ORGANIZATION_SCHEMA_SAID, UtcTimestamp, VerificationPolicy,
    VerifiedKel, Verifier,
};
use tokio::time::timeout;

use crate::mesh_support::{Fallible, GATEWAY_SEED, TestOutcome, custody, infra_aid};

const STEP_TIMEOUT: Duration = Duration::from_secs(20);
const ISSUED_AT: &str = "2026-04-01T10:03:00.000000+00:00";
const REVOKED_AT: &str = "2026-04-01T10:04:00.000000+00:00";
const ORG_ATTRS_JSON: &str = "{\"display_name\":\"Selo Lab\",\"dt\":\"2026-04-01T10:00:00.000000+00:00\",\"org_slug\":\"selo-lab\",\"primary_domain\":\"selo.example\"}";

pub(crate) fn blake3_32(tag: &[u8]) -> Fallible<[u8; 32]> {
    let d = digest(DigestCode::Blake3_256, tag)?;
    let mut out = [0_u8; 32];
    out.copy_from_slice(d.raw());
    Ok(out)
}

pub(crate) fn salt128_from(tag: &[u8]) -> Fallible<Noncer<'static>> {
    let bytes = blake3_32(tag)?;
    Ok(MatterBuilder::new()
        .with_code(NoncerCode::Salt128)
        .with_raw(bytes[..16].to_vec())?
        .build()?
        .into_static())
}

pub(crate) fn parse_said_qb64(qb64: &str) -> Fallible<Said<'static>> {
    let matter = MatterBuilder::new()
        .from_qualified_base64(qb64.as_bytes())?
        .narrow::<DigestCode>()?
        .into_static();
    Ok(Said::from_matter(matter))
}

/// Format current Unix epoch seconds as canonical KERI ISO-8601 UTC (`YYYY-MM-DDTHH:MM:SS.000000+00:00`)
/// so live `ExnExternalSenderVerifier` wall-clock freshness checks pass on any date.
pub(crate) fn current_keri_utc_datetime() -> Fallible<String> {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let days = i64::try_from(secs / 86_400)?;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    // Howard Hinnant's civil-from-days algorithm (proleptic Gregorian calendar).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }

    let formatted =
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.000000+00:00");
    let _parsed = UtcTimestamp::parse(&formatted)?;
    Ok(formatted)
}

pub(crate) fn sign_external_exn(
    sender_aid: &ControllerAid,
    sender_custody: &SoftwareCustody,
    sender_kel: &VerifiedKel,
    owner_aid: &ControllerAid,
    datetime: &str,
) -> Fallible<(CesrFrame, CommandSaid)> {
    let schema = parse_said_qb64(SELO_ORGANIZATION_SCHEMA_SAID)?;
    let started = IpexExchangeMachine::start_apply(
        &OutboundApplyDraft {
            sender: sender_aid.as_identifier(),
            recipient: owner_aid.as_identifier(),
            schema_said: &schema,
            attributes_json: "{}",
            message: "external-mesh-invite",
            datetime,
        },
        sender_custody,
        &sender_kel.state(),
        &CredentialProfile::standard(),
        DEFAULT_CESR_FRAME_LIMITS.json,
    )?;
    let verified_exn = Verifier::new(VerificationPolicy::standard())
        .verify_signed_message_against(sender_kel, started.frame.as_bytes())?;
    let cmd_said = CommandSaid::new(verified_exn.envelope_said().clone());
    Ok((started.frame, cmd_said))
}

pub(crate) fn build_external_envelope(
    recipient: &DeviceNodeAid,
    sender: &ControllerAid,
    command_said: &CommandSaid,
    ciphertext_tag: u8,
) -> Fallible<MailboxEnqueue> {
    let mut env = mailbox_envelope_from(1, 1, ciphertext_tag)?;
    env.recipient_node = recipient.clone();
    env.sender_aid = SenderAid::from(sender.clone());
    env.command_said = command_said.clone();
    env.envelope_said = EnvelopeSaid::derive(&env.sealed_envelope)?;
    Ok(env)
}

/// The controllers of the devices a relay hosts mailboxes for.
#[derive(Clone)]
pub(crate) struct KnownDevices {
    pub(crate) owners: BTreeMap<DeviceNodeAid, ControllerAid>,
}

impl Service<ResolveDeviceController, StoreFault> for KnownDevices {
    type Runner = Self;

    fn prepare(&mut self) -> Self {
        self.clone()
    }

    fn run(
        known: Self,
        operation: ResolveDeviceController,
    ) -> impl Future<Output = Outcome<ResolveDeviceController, StoreFault>> + Send + 'static {
        ready(match known.owners.get(&operation.device) {
            Some(owner) => Outcome::Completed(owner.clone()),
            None => Outcome::Rejected {
                operation,
                reason: MailboxOwnerRefusal::UnknownDevice,
            },
        })
    }
}

/// A call made by the authenticated principal `principal_qb64`.
pub(crate) fn call_from(principal_qb64: &str) -> Fallible<CallContext> {
    let principal: PrincipalAid = principal_qb64.parse()?;
    let runtime = RuntimeSessionId::try_from(Box::<str>::from("selo-gateway-test"))
        .map_err(|err| format!("runtime id refused: {err:?}"))?;
    Ok(CallContext::new(
        CallerSession { principal, runtime },
        None,
        OperationPermission::Send,
    ))
}

async fn settled<Work: Future>(label: &str, work: Work) -> Fallible<Work::Output> {
    timeout(STEP_TIMEOUT, Box::pin(work))
        .await
        .map_err(|elapsed| format!("timed out in {label}: {elapsed}").into())
}

/// A controller whose key events are receipted by the witnesses it designates.
pub(crate) struct WitnessedController {
    pub(crate) aid: ControllerAid,
    pub(crate) custody: SoftwareCustody,
    ledger: ControllerLedger,
    stream: Vec<u8>,
    pub(crate) kel: VerifiedKel,
}

impl WitnessedController {
    /// Incept a controller designating `witnesses`, all of which must receipt its events.
    pub(crate) async fn incept_at(witnesses: &[Witness<'_>], seed: u8) -> Fallible<Self> {
        let custody = custody(seed)?;
        let prefixes = witnesses
            .iter()
            .map(|witness| witness.aid.as_basic_prefix().clone())
            .collect();
        let threshold = u32::try_from(witnesses.len())?;
        let config =
            InceptionConfig::from_custody(&custody)?.with_witnesses(prefixes, Some(threshold));
        let incepted = incept(&custody, &config)?;
        let mut stream = Vec::new();
        let kel = witnessed(witnesses, &mut stream, incepted.inception_frame).await?;
        Ok(Self {
            aid: incepted.aid,
            custody,
            ledger: incepted.controller,
            stream,
            kel,
        })
    }

    /// Seal `event` in this controller's log, have `witnesses` receipt the seal, and return
    /// what a gateway submits to the registry.
    async fn anchored(
        &mut self,
        witnesses: &[Witness<'_>],
        event: &TelEvent<'_>,
    ) -> Fallible<TelFrameSubmission> {
        let staged = stage_v1_tel_event(&mut self.ledger, &self.custody, &self.kel, event)?;
        let anchor = staged.anchored_interaction;
        self.kel = witnessed(witnesses, &mut self.stream, anchor.interaction_frame).await?;
        self.ledger.observe_kel(&self.kel)?;
        Ok(TelFrameSubmission {
            issuer: self.aid.clone(),
            anchoring_kel_sn: anchor.sn,
            tel_frame: staged.tel_frame,
        })
    }
}

/// One witness a controller designates, and where it takes events.
#[derive(Clone)]
pub(crate) struct Witness<'hub> {
    pub(crate) aid: InfraNodeAid,
    pub(crate) ingress: &'hub ActorRef<WitnessIngress>,
}

/// Have `witnesses` commit and receipt `event`, and verify the log `stream` holds with it.
async fn witnessed(
    witnesses: &[Witness<'_>],
    stream: &mut Vec<u8>,
    event: CesrFrame,
) -> Fallible<VerifiedKel> {
    stream.extend_from_slice(event.as_bytes());
    for witness in witnesses {
        let ack = settled("witness_event", witness.ingress.submit(event.clone())).await???;
        let WitnessAck::Receipted { receipt } = ack else {
            return Err(format!("expected WitnessAck::Receipted, got {ack:?}").into());
        };
        stream.extend_from_slice(receipt.as_bytes());
    }
    Ok(Verifier::new(VerificationPolicy::standard()).verify_kel_stream(stream)?)
}

/// A transaction event, and the SAID it is known by.
struct NamedEvent {
    said: EventSaid,
    event: TelEvent<'static>,
}

fn registry_of(issuer: &ControllerAid) -> Fallible<NamedEvent> {
    let nonce = salt128_from(b"single-hub-vcp")?;
    let config = vec![ConfigTrait::NoBackers];
    let serialized = RegistryInceptionBuilder::new(issuer.as_identifier().clone(), nonce.clone())
        .config(config.clone())
        .build()?;
    Ok(NamedEvent {
        said: EventSaid::new(serialized.said().clone()),
        event: TelEvent::RegistryInception(RegistryInception::new(RegistryInceptionFields {
            said: serialized.said().clone(),
            issuer: issuer.as_identifier().clone(),
            config,
            backer_threshold: Toad::exact(0, 0)?,
            backers: Vec::new(),
            nonce,
        })?),
    })
}

/// One credential's place in its registry, and the two events of its life.
struct CredentialEvents {
    credential: EventSaid,
    issuance: TelEvent<'static>,
    revocation: TelEvent<'static>,
}

/// A credential of `issuer` in `registry`.
fn credential_in(registry: &EventSaid, issuer: &ControllerAid) -> Fallible<CredentialEvents> {
    let issuer_id = issuer.as_identifier().clone();
    let schema = parse_said_qb64(SELO_ORGANIZATION_SCHEMA_SAID)?;
    let credential = AcdcBuilder::with_schema_said(issuer_id.clone(), schema)
        .nonce(salt128_from(b"single-hub-acdc")?)
        .subject_nonce(salt128_from(b"single-hub-subject")?)
        .registry(registry.as_said().clone())
        .targeted_attributes(issuer_id, Some(ORG_ATTRS_JSON))?
        .disclosure(AcdcDisclosure::Full)
        .build()?;
    let iss = IssueBuilder::new(
        credential.said().clone(),
        registry.as_said().clone(),
        ISSUED_AT,
    )
    .build()?;
    let rev = RevokeBuilder::new(
        credential.said().clone(),
        registry.as_said().clone(),
        iss.said().clone(),
        REVOKED_AT,
    )
    .build()?;
    Ok(CredentialEvents {
        credential: EventSaid::new(credential.said().clone()),
        issuance: TelEvent::Issue(Issue::new(
            iss.said().clone(),
            credential.said().clone(),
            registry.as_said().clone(),
            Cow::Borrowed(ISSUED_AT),
        )),
        revocation: TelEvent::Revoke(Revoke::new(
            rev.said().clone(),
            credential.said().clone(),
            registry.as_said().clone(),
            iss.said().clone(),
            Cow::Borrowed(REVOKED_AT),
        )),
    })
}

/// A pushed authorization request a gateway stages under `request_uri`.
pub(crate) fn authorization_request(request_uri: &str) -> StageParRpcRequest {
    StageParRpcRequest {
        request_uri: request_uri.to_owned(),
        client_id: "https://client.selo.example".to_owned(),
        redirect_uri: "https://client.selo.example/cb".to_owned(),
        pkce_s256_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".to_owned(),
        scope: Some("openid selo.identity".to_owned()),
        state: Some("st-1".to_owned()),
        rar_authorization_details_json: None,
        dpop_jkt: None,
        ttl_secs: 90,
    }
}

/// The gateway services of one hub, as its node hands them out.
pub(crate) struct GatewayServices<'hub> {
    /// The hub's own witness.
    pub(crate) witness: Witness<'hub>,
    /// A witness on another hub, whose receipts this hub does not hold.
    pub(crate) other_witness: Witness<'hub>,
    pub(crate) registry: &'hub ActorRef<TelRegistryIngress>,
    pub(crate) oauth: &'hub ActorRef<OAuthGrantIngress>,
    pub(crate) mailboxes: &'hub VirtualActors<DeviceMailboxActor, DeviceNodeAid>,
    /// A device the hub hosts a mailbox for.
    pub(crate) device: DeviceNodeAid,
    /// The controller of that device.
    pub(crate) owner: ControllerAid,
}

impl GatewayServices<'_> {
    /// Issue and revoke a credential, burn an OAuth request, and deliver external mail, each
    /// once, and see the hub refuse what its own witness cannot vouch for. Returns where the
    /// revoked credential is recorded.
    pub(crate) async fn drive(&self) -> Fallible<TelStatusQuery> {
        let revoked = Box::pin(self.records_a_credential_of_a_witnessed_issuer()).await?;
        Box::pin(self.refuses_an_issuer_short_of_its_witness_threshold()).await?;
        Box::pin(self.burns_an_authorization_request_once_for_a_pinned_gateway()).await?;
        Box::pin(self.delivers_external_mail_once_for_a_pinned_gateway()).await?;
        Box::pin(self.refuses_mail_of_a_sender_it_hosts_no_log_of()).await?;
        Ok(revoked)
    }

    async fn records_a_credential_of_a_witnessed_issuer(&self) -> Fallible<TelStatusQuery> {
        let designated = [self.witness.clone()];
        let mut controller = WitnessedController::incept_at(&designated, 0xA1).await?;
        let registry = registry_of(&controller.aid)?;
        let opened = self
            .recorded(controller.anchored(&designated, &registry.event).await?)
            .await?;
        assert_eq!(opened.ilk, TelIlk::Vcp);
        assert_eq!(opened.registry_said, registry.said);

        let events = credential_in(&registry.said, &controller.aid)?;
        let query = TelStatusQuery {
            registry_said: registry.said,
            subject_said: events.credential,
        };
        for (event, ilk) in [
            (&events.issuance, TelIlk::Iss),
            (&events.revocation, TelIlk::Rev),
        ] {
            let head = self
                .recorded(controller.anchored(&designated, event).await?)
                .await?;
            assert_eq!(head.ilk, ilk);
            assert_eq!(head.subject_said, query.subject_said);
            let standing = settled(
                "query_status",
                self.registry.query_tel_status(query.clone()),
            )
            .await???;
            assert_eq!(standing.head, head);
        }
        Ok(query)
    }

    /// The record the registry makes of `submission`.
    async fn recorded(&self, submission: TelFrameSubmission) -> Fallible<TelCommittedRecord> {
        Ok(settled("submit_tel", self.registry.submit_tel_frame(submission)).await???)
    }

    /// The issuer's log is fully witnessed, but the hub holds only its own receipts of it, and
    /// must not take one receipt for two.
    async fn refuses_an_issuer_short_of_its_witness_threshold(&self) -> TestOutcome {
        let designated = [self.witness.clone(), self.other_witness.clone()];
        let mut issuer = WitnessedController::incept_at(&designated, 0xA2).await?;
        let registry = registry_of(&issuer.aid)?;
        let submission = issuer.anchored(&designated, &registry.event).await?;
        let refused = settled(
            "submit_short_vcp",
            self.registry.submit_tel_frame(submission),
        )
        .await??;
        assert_eq!(refused, Err(TelRegistryRefusal::Unavailable));
        Ok(())
    }

    async fn burns_an_authorization_request_once_for_a_pinned_gateway(&self) -> TestOutcome {
        let gateway = call_from(&infra_aid(GATEWAY_SEED)?.to_qb64())?;
        let stranger = call_from(&infra_aid(0xD8)?.to_qb64())?;
        let request = authorization_request("urn:ietf:params:oauth:request_uri:single-hub");
        let refused = settled(
            "stranger_stage_par",
            self.oauth.stage_par(stranger, request.clone()),
        )
        .await??;
        assert_eq!(refused, Err(OAuthGrantRpcRefusal::UnauthorizedCaller));

        settled(
            "gateway_stage_par",
            self.oauth.stage_par(gateway.clone(), request.clone()),
        )
        .await???;
        let consume = ConsumeParRpcRequest {
            request_uri: request.request_uri,
            client_id: request.client_id.clone(),
        };
        let consumed = settled(
            "gateway_consume_par",
            self.oauth.consume_par(gateway.clone(), consume.clone()),
        )
        .await???;
        assert_eq!(consumed.client_id, request.client_id);
        let replayed = settled(
            "gateway_consume_par_again",
            self.oauth.consume_par(gateway, consume),
        )
        .await??;
        assert_eq!(
            replayed,
            Err(OAuthGrantRpcRefusal::AlreadyConsumedOrReplayed)
        );
        Ok(())
    }

    /// The sender's log is not sent along, so the hub proves the message from the log and
    /// receipts it hosts.
    async fn delivers_external_mail_once_for_a_pinned_gateway(&self) -> TestOutcome {
        let gateway = call_from(&infra_aid(GATEWAY_SEED)?.to_qb64())?;
        let stranger = call_from(&infra_aid(0xD8)?.to_qb64())?;
        let sender = WitnessedController::incept_at(slice::from_ref(&self.witness), 0xA3).await?;
        let first = self.external_mail(&sender, 0x41)?;
        let refused = self.enqueue(stranger, first.clone()).await?;
        assert_eq!(refused, Err(RelayRefusal::UnauthorizedCaller));

        let queued = self.enqueue(gateway.clone(), first.clone()).await??;
        assert_eq!(queued.disposition, EnqueueDisposition::Enqueued);
        let mailbox = self.mailboxes.for_key(&self.device);
        let device = call_from(&self.device.to_qb64())?;
        let fetched = settled(
            "fetch_external",
            mailbox.fetch_batch(
                device.clone(),
                self.device.clone(),
                MailboxFetch {
                    after: MailboxCursor::Start,
                    limit: MailboxFetchLimit::new(8)?,
                },
            ),
        )
        .await???;
        let saids: Vec<_> = fetched
            .items()
            .iter()
            .map(|item| item.envelope_said.clone())
            .collect();
        assert_eq!(saids, slice::from_ref(&first.envelope.envelope_said));
        let _acknowledged = settled(
            "ack_external",
            mailbox.ack_up_to(
                device,
                self.device.clone(),
                MailboxSeq::new(NonZeroU64::MIN),
            ),
        )
        .await???;

        let resealed = ExternalMailboxEnqueue {
            envelope: build_external_envelope(
                &self.device,
                &sender.aid,
                &first.envelope.command_said,
                0x42,
            )?,
            proof: first.proof,
        };
        let replayed = self.enqueue(gateway, resealed).await?;
        assert_eq!(replayed, Err(RelayRefusal::ReplayedExternalExn));
        Ok(())
    }

    async fn refuses_mail_of_a_sender_it_hosts_no_log_of(&self) -> TestOutcome {
        let gateway = call_from(&infra_aid(GATEWAY_SEED)?.to_qb64())?;
        let custody = custody(0xA4)?;
        let incepted = incept(&custody, &InceptionConfig::from_custody(&custody)?)?;
        let kel = Verifier::new(VerificationPolicy::standard())
            .verify_kel_stream(incepted.inception_frame.as_bytes())?;
        let unknown = WitnessedController {
            aid: incepted.aid,
            custody,
            ledger: incepted.controller,
            stream: Vec::new(),
            kel,
        };
        let refused = self
            .enqueue(gateway, self.external_mail(&unknown, 0x43)?)
            .await?;
        assert_eq!(refused, Err(RelayRefusal::SenderKeyStateUnavailable));
        Ok(())
    }

    fn external_mail(
        &self,
        sender: &WitnessedController,
        ciphertext_tag: u8,
    ) -> Fallible<ExternalMailboxEnqueue> {
        let (signed_exn, command_said) = sign_external_exn(
            &sender.aid,
            &sender.custody,
            &sender.kel,
            &self.owner,
            &current_keri_utc_datetime()?,
        )?;
        Ok(ExternalMailboxEnqueue {
            envelope: build_external_envelope(
                &self.device,
                &sender.aid,
                &command_said,
                ciphertext_tag,
            )?,
            proof: ExternalSenderProof {
                signed_exn,
                inline_sender_kel: None,
            },
        })
    }

    async fn enqueue(
        &self,
        caller: CallContext,
        mail: ExternalMailboxEnqueue,
    ) -> Fallible<MailboxEnqueueAnswer> {
        let mailbox = self.mailboxes.for_key(&self.device);
        Ok(settled(
            "enqueue_external",
            mailbox.enqueue_external(caller, self.device.clone(), mail),
        )
        .await??)
    }
}
