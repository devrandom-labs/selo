//! Signed routed messages: BADA discovery replies, `/logs` queries, and KRAM
//! request timeliness.
//!
//! `corpus/discovery/v1.jsonl` (KERI 1.0, genus 1.00) and `v2.jsonl` (KERI 2.00,
//! genus 2.00) are keripy-signed query and reply frames with the signer's
//! establishment event beside each row.

mod kel_fixtures;

use core::time::Duration;
use std::sync::LazyLock;

use bytes::BytesMut;
use cesr::core::counter::CounterCodeV1;
use cesr::core::indexer::code::IndexMode;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, MatterCode};
use cesr::core::version::CesrVersion;
use cesr::crypto::digest;
use cesr_stream::encode::EncodeCount;
use cesr_stream::group::{ControllerIdxSigs, TransIdxSigGroups};
use cesr_stream::version::{CesrEncode, V1};
use keri::{
    DiscoveryError, DiscoveryVerdict, ExchangeError, KeyStateSnapshot, KramAcceptance, KramAuth,
    KramError, KramPolicy, KramTransaction, KramWindows, Rejection, ReplyVersion, UtcTimestamp,
};
use keri_codec::error::{CodecError, DeserializeError};
use keri_codec::{Deserialize, InceptionBuilder, JsonLimits};
use keri_events::{Identifier, KeriEvent, ProtocolGenusVersion, Said, SigningThreshold};
use selo_verify::{
    EndpointRoleAuthorization, EndpointRoleClaim, EndpointRoleStanding, ReplyEvidence,
    RequestFramingError, TimelinessEvidence, VerificationPolicy, VerifiedKel, Verifier,
    VerifyError,
};
use serde_json::Value;

use kel_fixtures::{
    ControllerKey, ed25519_key, inception, rotation, sign_frame, sign_frame_at_indices,
    sign_genus_2_frame, stream,
};

type TestOutcome = Result<(), Box<dyn std::error::Error>>;

static KERI10_ROWS: LazyLock<Vec<Value>> =
    LazyLock::new(|| rows(include_str!("corpus/discovery/v1.jsonl")));
static KERI20_ROWS: LazyLock<Vec<Value>> =
    LazyLock::new(|| rows(include_str!("corpus/discovery/v2.jsonl")));

/// Unix nanoseconds of `2026-10-01T00:00:01.000000+00:00`, the `dt` of both
/// `rpy_end_add` rows.
const END_ADD_UTC_NANOS: i128 = 1_790_812_801_000_000_000;

/// Identifier that signs every transferable `corpus/discovery/v1.jsonl` row.
const KERI10_SIGNER: &str = "ED2eohTZzRaA1p2n6HmTnO4nF8p1CmLLt_UznkoF25sf";

const WINDOWS: KramWindows = KramWindows {
    drift: Duration::from_secs(1),
    short_lag: Duration::from_secs(10),
    long_lag: Duration::from_secs(60),
    exchange_lag: Duration::from_secs(300),
};

fn rows(corpus: &str) -> Vec<Value> {
    corpus
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect()
}

fn field<'r>(
    corpus: &'r [Value],
    case: &str,
    name: &str,
) -> Result<&'r str, Box<dyn std::error::Error>> {
    corpus
        .iter()
        .find(|row| row["case"] == case)
        .and_then(|row| row[name].as_str())
        .ok_or_else(|| format!("corpus row {case} has no {name}").into())
}

fn signer_state(
    corpus: &[Value],
    case: &str,
) -> Result<KeyStateSnapshot, Box<dyn std::error::Error>> {
    let raw = field(corpus, case, "signer_est_raw")?;
    let KeriEvent::Inception(icp) =
        KeriEvent::deserialize(raw.as_bytes(), JsonLimits::new(1024, 32))?
    else {
        return Err("signer establishment is not an inception".into());
    };
    Ok(KeyStateSnapshot::genesis(&icp))
}

/// `body_case`'s body followed by `attachment_case`'s attachments.
fn regrafted(
    corpus: &[Value],
    body_case: &str,
    attachment_case: &str,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let donor_body = field(corpus, attachment_case, "raw")?;
    let donor_signed = field(corpus, attachment_case, "signed")?;
    let attachments = donor_signed
        .strip_prefix(donor_body)
        .ok_or("signed frame does not start with its body")?;
    Ok([field(corpus, body_case, "raw")?, attachments]
        .concat()
        .into_bytes())
}

fn genus_1() -> Verifier {
    Verifier::new(VerificationPolicy::standard())
}

fn genus_2() -> Verifier {
    Verifier::new(VerificationPolicy::standard().with_genus(CesrVersion::V2))
}

const fn no_evidence<'a>() -> ReplyEvidence<'a> {
    ReplyEvidence {
        historical_signer: None,
        accepted_subject: None,
        previous: None,
    }
}

fn at(text: &str) -> Result<UtcTimestamp, Box<dyn std::error::Error>> {
    Ok(UtcTimestamp::parse(text)?)
}

fn timeliness<'a>(
    policy: &'a KramPolicy,
    now: UtcTimestamp,
    sender_state: Option<&'a KeyStateSnapshot>,
) -> TimelinessEvidence<'a> {
    TimelinessEvidence {
        policy,
        now,
        sender_state,
        cached: None,
        transaction: KramTransaction::Message,
    }
}

#[test]
fn transferable_reply_authenticates_only_against_the_signers_historical_state() -> TestOutcome {
    let signed = field(&KERI10_ROWS, "rpy_end_add", "signed")?;
    let state = signer_state(&KERI10_ROWS, "rpy_end_add")?;

    let awaiting = genus_1().judge_discovery_reply(signed.as_bytes(), no_evidence());
    assert!(
        matches!(
            awaiting,
            Err(VerifyError::Discovery(DiscoveryError::MissingSignerState))
        ),
        "{awaiting:?}"
    );

    let verdict = genus_1().judge_discovery_reply(
        signed.as_bytes(),
        ReplyEvidence {
            historical_signer: Some(&state),
            ..no_evidence()
        },
    )?;
    assert_eq!(
        verdict,
        DiscoveryVerdict::Authenticated(ReplyVersion {
            establishment_sn: 0,
            utc_nanos: END_ADD_UTC_NANOS,
        })
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn replayed_reply_is_stale_and_only_a_strictly_older_version_is_superseded() -> TestOutcome {
    let signed = field(&KERI10_ROWS, "rpy_end_add", "signed")?;
    let state = signer_state(&KERI10_ROWS, "rpy_end_add")?;
    let accepted = ReplyVersion {
        establishment_sn: 0,
        utc_nanos: END_ADD_UTC_NANOS,
    };
    let judge = |previous: ReplyVersion| {
        genus_1().judge_discovery_reply(
            signed.as_bytes(),
            ReplyEvidence {
                historical_signer: Some(&state),
                accepted_subject: None,
                previous: Some(previous),
            },
        )
    };

    let replayed = judge(accepted);
    assert!(
        matches!(replayed, Err(VerifyError::Discovery(DiscoveryError::Stale))),
        "{replayed:?}"
    );
    let after_newer = judge(ReplyVersion {
        utc_nanos: END_ADD_UTC_NANOS + 1,
        ..accepted
    });
    assert!(
        matches!(
            after_newer,
            Err(VerifyError::Discovery(DiscoveryError::Stale))
        ),
        "{after_newer:?}"
    );
    assert_eq!(
        judge(ReplyVersion {
            utc_nanos: END_ADD_UTC_NANOS - 1,
            ..accepted
        })?,
        DiscoveryVerdict::Authenticated(accepted)
    );
    Ok(())
}

#[test]
fn nontransferable_reply_authenticates_from_its_own_prefix() -> TestOutcome {
    let signed = field(&KERI10_ROWS, "rpy_loc_nontrans", "signed")?;

    let verdict = genus_1().judge_discovery_reply(signed.as_bytes(), no_evidence())?;

    let DiscoveryVerdict::Authenticated(version) = verdict else {
        return Err("a signed nontransferable reply was only a hint".into());
    };
    assert_eq!(version.establishment_sn, 0);
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn key_state_notice_awaits_the_subjects_accepted_state() -> TestOutcome {
    let signed = field(&KERI10_ROWS, "rpy_ksn", "signed")?;
    let state = signer_state(&KERI10_ROWS, "rpy_ksn")?;

    let awaiting = genus_1().judge_discovery_reply(
        signed.as_bytes(),
        ReplyEvidence {
            historical_signer: Some(&state),
            ..no_evidence()
        },
    );
    assert!(
        matches!(
            awaiting,
            Err(VerifyError::Discovery(DiscoveryError::MissingSubjectState))
        ),
        "{awaiting:?}"
    );

    let verdict = genus_1().judge_discovery_reply(
        signed.as_bytes(),
        ReplyEvidence {
            historical_signer: Some(&state),
            accepted_subject: Some(&state),
            previous: None,
        },
    )?;
    assert!(matches!(verdict, DiscoveryVerdict::Authenticated(_)));
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn oobi_reply_is_an_untrusted_hint_whatever_evidence_is_offered() -> TestOutcome {
    let signed = field(&KERI10_ROWS, "rpy_oobi_untrusted", "signed")?;
    let state = signer_state(&KERI10_ROWS, "rpy_end_add")?;

    assert_eq!(
        genus_1().judge_discovery_reply(signed.as_bytes(), no_evidence())?,
        DiscoveryVerdict::UntrustedHint
    );
    assert_eq!(
        genus_1().judge_discovery_reply(
            signed.as_bytes(),
            ReplyEvidence {
                historical_signer: Some(&state),
                accepted_subject: Some(&state),
                previous: None,
            },
        )?,
        DiscoveryVerdict::UntrustedHint
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn reply_carrying_another_replys_signature_is_rejected() -> TestOutcome {
    let forged = regrafted(&KERI10_ROWS, "rpy_end_add", "rpy_end_cut")?;
    let state = signer_state(&KERI10_ROWS, "rpy_end_add")?;

    let outcome = genus_1().judge_discovery_reply(
        &forged,
        ReplyEvidence {
            historical_signer: Some(&state),
            ..no_evidence()
        },
    );

    assert!(
        matches!(
            outcome,
            Err(VerifyError::Discovery(DiscoveryError::BadSignature))
        ),
        "{outcome:?}"
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn reply_with_bytes_after_its_frame_is_rejected() -> TestOutcome {
    let mut padded = field(&KERI10_ROWS, "rpy_end_add", "signed")?
        .as_bytes()
        .to_vec();
    padded.extend_from_slice(field(&KERI10_ROWS, "rpy_end_cut", "signed")?.as_bytes());

    let outcome = genus_1().judge_discovery_reply(&padded, no_evidence());

    assert!(
        matches!(outcome, Err(VerifyError::TrailingBytes)),
        "{outcome:?}"
    );
    Ok(())
}

#[test]
fn empty_reply_is_refused_before_parsing() {
    let outcome = genus_1().judge_discovery_reply(&[], no_evidence());

    assert!(
        matches!(outcome, Err(VerifyError::FrameSize)),
        "{outcome:?}"
    );
}

#[test]
#[cfg_attr(miri, ignore)]
fn keri20_reply_whose_sender_is_not_its_signer_is_rejected() -> TestOutcome {
    let state = signer_state(&KERI20_ROWS, "rpy_end_add")?;
    let evidence = ReplyEvidence {
        historical_signer: Some(&state),
        ..no_evidence()
    };

    let honest = genus_2().judge_discovery_reply(
        field(&KERI20_ROWS, "rpy_end_add", "signed")?.as_bytes(),
        evidence,
    )?;
    assert_eq!(
        honest,
        DiscoveryVerdict::Authenticated(ReplyVersion {
            establishment_sn: 0,
            utc_nanos: END_ADD_UTC_NANOS,
        })
    );

    let mismatched = genus_2().judge_discovery_reply(
        field(&KERI20_ROWS, "rpy_sender_mismatch", "signed")?.as_bytes(),
        evidence,
    );
    assert!(
        matches!(
            mismatched,
            Err(VerifyError::Discovery(DiscoveryError::SenderMismatch))
        ),
        "{mismatched:?}"
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn logs_query_names_its_authenticated_requester_and_target() -> TestOutcome {
    let signed = field(&KERI10_ROWS, "qry_kel", "signed")?;
    let state = signer_state(&KERI10_ROWS, "qry_kel")?;

    let awaiting = genus_1().authenticate_logs_query(signed.as_bytes(), None);
    assert!(
        matches!(
            awaiting,
            Err(VerifyError::Discovery(DiscoveryError::MissingSignerState))
        ),
        "{awaiting:?}"
    );

    let query = genus_1().authenticate_logs_query(signed.as_bytes(), Some(&state))?;
    assert_eq!(&query.requester, state.view().prefix());
    assert_eq!(&query.target, state.view().prefix());
    assert_eq!(query.from_sn, 0);
    Ok(())
}

#[test]
fn timely_request_is_accepted_at_both_edges_of_its_window() -> TestOutcome {
    let signed = field(&KERI20_ROWS, "rpy_end_add", "signed")?;
    let state = signer_state(&KERI20_ROWS, "rpy_end_add")?;
    let policy = KramPolicy::try_from(WINDOWS)?;
    let accepted = KramAcceptance {
        datetime: at("2026-10-01T00:00:01.000000+00:00")?,
        auth: KramAuth::SingleKey,
        lag: Duration::from_secs(10),
    };
    let judge = |now: &str| -> Result<_, Box<dyn std::error::Error>> {
        Ok(genus_2().judge_request_timeliness(
            signed.as_bytes(),
            timeliness(&policy, at(now)?, Some(&state)),
        ))
    };

    assert_eq!(judge("2026-10-01T00:00:00.000000+00:00")??, accepted);
    assert_eq!(judge("2026-10-01T00:00:12.000000+00:00")??, accepted);

    let too_new = judge("2026-09-30T23:59:59.999999+00:00")?;
    let latest = at("2026-10-01T00:00:00.999999+00:00")?;
    assert!(
        matches!(
            &too_new,
            Err(VerifyError::Timeliness(KramError::TooNew { datetime, latest: bound }))
                if *datetime == accepted.datetime && *bound == latest
        ),
        "{too_new:?}"
    );

    let expired = judge("2026-10-01T00:00:12.000001+00:00")?;
    let earliest = at("2026-10-01T00:00:01.000001+00:00")?;
    assert!(
        matches!(
            &expired,
            Err(VerifyError::Timeliness(KramError::TooOld { datetime, earliest: bound }))
                if *datetime == accepted.datetime && *bound == earliest
        ),
        "{expired:?}"
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn replayed_request_is_not_newer_than_the_cached_one() -> TestOutcome {
    let signed = field(&KERI20_ROWS, "rpy_end_add", "signed")?;
    let state = signer_state(&KERI20_ROWS, "rpy_end_add")?;
    let policy = KramPolicy::try_from(WINDOWS)?;
    let datetime = at("2026-10-01T00:00:01.000000+00:00")?;
    let judge = |cached: UtcTimestamp| {
        genus_2().judge_request_timeliness(
            signed.as_bytes(),
            TimelinessEvidence {
                cached: Some(cached),
                ..timeliness(&policy, datetime, Some(&state))
            },
        )
    };

    let replayed = judge(datetime);
    assert!(
        matches!(
            &replayed,
            Err(VerifyError::Timeliness(KramError::NotNewer { datetime: seen, cached }))
                if *seen == datetime && *cached == datetime
        ),
        "{replayed:?}"
    );
    assert_eq!(
        judge(at("2026-10-01T00:00:00.999999+00:00")?)?.datetime,
        datetime
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn timely_request_awaits_the_senders_key_state() -> TestOutcome {
    let signed = field(&KERI20_ROWS, "rpy_end_add", "signed")?;
    let policy = KramPolicy::try_from(WINDOWS)?;

    let outcome = genus_2().judge_request_timeliness(
        signed.as_bytes(),
        timeliness(&policy, at("2026-10-01T00:00:01.000000+00:00")?, None),
    );

    assert!(
        matches!(
            outcome,
            Err(VerifyError::Timeliness(KramError::MissingSenderState))
        ),
        "{outcome:?}"
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn timely_request_carrying_another_messages_signature_is_rejected() -> TestOutcome {
    let forged = regrafted(&KERI20_ROWS, "rpy_end_add", "qry_kel")?;
    let state = signer_state(&KERI20_ROWS, "rpy_end_add")?;
    let policy = KramPolicy::try_from(WINDOWS)?;

    let outcome = genus_2().judge_request_timeliness(
        &forged,
        timeliness(
            &policy,
            at("2026-10-01T00:00:01.000000+00:00")?,
            Some(&state),
        ),
    );

    assert!(
        matches!(
            outcome,
            Err(VerifyError::Timeliness(KramError::Signatures(
                Rejection::MissingSignatures { verified: 0 }
            )))
        ),
        "{outcome:?}"
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn request_is_refused_when_its_framing_cannot_name_one_signing_sender() -> TestOutcome {
    let policy = KramPolicy::try_from(WINDOWS)?;
    let now = at("2026-10-01T00:00:05.000000+00:00")?;
    let keri20_state = signer_state(&KERI20_ROWS, "rpy_end_add")?;
    let keri10_state = signer_state(&KERI10_ROWS, "rpy_end_add")?;

    let no_sender = genus_1().judge_request_timeliness(
        field(&KERI10_ROWS, "rpy_end_add", "signed")?.as_bytes(),
        timeliness(&policy, now, Some(&keri10_state)),
    );
    assert!(
        matches!(
            no_sender,
            Err(VerifyError::RequestFraming(RequestFramingError::NoSender))
        ),
        "{no_sender:?}"
    );

    let couple_signed = genus_2().judge_request_timeliness(
        field(&KERI20_ROWS, "rpy_loc_nontrans", "signed")?.as_bytes(),
        timeliness(&policy, now, Some(&keri20_state)),
    );
    assert!(
        matches!(
            couple_signed,
            Err(VerifyError::RequestFraming(
                RequestFramingError::NoTransferableSigner
            ))
        ),
        "{couple_signed:?}"
    );

    let other_signer = genus_2().judge_request_timeliness(
        field(&KERI20_ROWS, "rpy_sender_mismatch", "signed")?.as_bytes(),
        timeliness(&policy, now, Some(&keri20_state)),
    );
    assert!(
        matches!(
            other_signer,
            Err(VerifyError::RequestFraming(
                RequestFramingError::SignerIsNotSender
            ))
        ),
        "{other_signer:?}"
    );
    Ok(())
}

const BASE64_URL_DIGITS: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// The attachments `case`'s signed frame carries after its body.
fn attachments_of<'r>(
    corpus: &'r [Value],
    case: &str,
) -> Result<&'r str, Box<dyn std::error::Error>> {
    field(corpus, case, "signed")?
        .strip_prefix(field(corpus, case, "raw")?)
        .ok_or_else(|| "signed frame does not start with its body".into())
}

/// `case`'s signed frame with `from`, found once in its attachments, replaced by `to`.
fn with_attachment_text(
    corpus: &[Value],
    case: &str,
    from: &str,
    to: &str,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let attachments = attachments_of(corpus, case)?;
    if attachments.matches(from).count() != 1 {
        return Err(format!("{from} does not occur exactly once in the attachments").into());
    }
    Ok([
        field(corpus, case, "raw")?,
        &attachments.replacen(from, to, 1),
    ]
    .concat()
    .into_bytes())
}

/// The body `render(size, said)` produces once it states its own size and
/// carries its own `BLAKE3-256` SAID.
fn sealed_body(
    render: impl Fn(usize, &str) -> Result<String, Box<dyn std::error::Error>>,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let placeholder = "#".repeat(44);
    let size = render(0, &placeholder)?.len();
    let said = digest(
        DigestCode::Blake3_256,
        render(size, &placeholder)?.as_bytes(),
    )?
    .to_qb64();
    Ok(render(size, &said)?.into_bytes())
}

/// KERI 1.0 `/end/role/add` reply in which `owner` authorizes itself.
fn keri10_end_role_reply(
    owner: &str,
    datetime: &str,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    sealed_body(|size, said| {
        Ok(format!(
            r#"{{"v":"KERI10JSON{size:06x}_","t":"rpy","d":"{said}","dt":"{datetime}","r":"/end/role/add","a":{{"cid":"{owner}","role":"witness","eid":"{owner}"}}}}"#
        ))
    })
}

/// KERI 2.00 `/end/role/add` reply sent by `owner`, authorizing itself.
fn keri20_end_role_reply(
    owner: &str,
    datetime: &str,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    sealed_body(|size, said| {
        let digits = [18_u32, 12, 6, 0]
            .iter()
            .map(|shift| {
                BASE64_URL_DIGITS
                    .get((size >> shift) & 63)
                    .map(|digit| char::from(*digit))
                    .ok_or("size digit out of range")
            })
            .collect::<Result<String, _>>()?;
        Ok(format!(
            r#"{{"v":"KERICAACAAJSON{digits}.","t":"rpy","d":"{said}","i":"{owner}","dt":"{datetime}","r":"/end/role/add","a":{{"cid":"{owner}","role":"witness","eid":"{owner}"}}}}"#
        ))
    })
}

/// KERI 1.0 query on a route other than `/logs`.
fn keri10_key_state_query(target: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    sealed_body(|size, said| {
        Ok(format!(
            r#"{{"v":"KERI10JSON{size:06x}_","t":"qry","d":"{said}","dt":"2026-10-01T00:00:00.000000+00:00","r":"/ksn","rr":"/reply","q":{{"i":"{target}","s":"0"}}}}"#
        ))
    })
}

/// Keys signing, by key-list position, as the establishment event `said` at
/// `sn` of the identifier `prefix`.
struct SigningEstablishment<'k> {
    prefix: &'k Said<'static>,
    sn: u16,
    said: &'k Said<'static>,
    keys: &'k [&'k ControllerKey],
}

impl SigningEstablishment<'_> {
    /// One transferable signer group over `body`.
    fn group(&self, body: &[u8]) -> Result<TransIdxSigGroups, Box<dyn std::error::Error>> {
        let signatures = self
            .keys
            .iter()
            .zip(0_u32..)
            .map(|(key, index)| key.signing.sign_indexed(body, index, IndexMode::Both))
            .collect::<Result<Vec<_>, _>>()?;
        let sequence = MatterBuilder::new()
            .with_code(MatterCode::Salt128)
            .with_raw(u128::from(self.sn).to_be_bytes().to_vec())?
            .build()?;
        Ok(TransIdxSigGroups::from_groups(&[(
            MatterBuilder::new().from_qualified_base64(self.prefix.to_qb64b())?,
            MatterBuilder::new().from_qualified_base64(sequence.to_qb64b())?,
            self.said.as_matter().clone(),
            ControllerIdxSigs::from_indexed_signatures(&signatures)?,
        )])?)
    }
}

/// `body` followed by one CESR genus 1.00 attachment group holding `groups`.
fn signed_by_groups(
    body: &[u8],
    groups: &[TransIdxSigGroups],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut attachments = BytesMut::new();
    for group in groups {
        CesrEncode::<V1>::encode_cesr(group, &mut attachments)?;
    }
    let quadlets = u32::try_from(attachments.len().div_euclid(4))?;
    let mut wire = body.to_vec();
    wire.extend_from_slice(&CounterCodeV1::AttachmentGroup.encode_count_auto(quadlets)?);
    wire.extend_from_slice(&attachments);
    Ok(wire)
}

/// A two-key, two-signature KERI 2.00 identifier and its verified log.
struct TwoKeySender {
    first: ControllerKey,
    second: ControllerKey,
    prefix: Said<'static>,
    kel: VerifiedKel,
}

impl TwoKeySender {
    fn incept() -> Result<Self, Box<dyn std::error::Error>> {
        let first = ed25519_key(0x61)?;
        let second = ed25519_key(0x62)?;
        let icp = InceptionBuilder::new()
            .keys(vec![first.verifying.clone(), second.verifying.clone()])
            .threshold(SigningThreshold::Simple(2))
            .next_keys(vec![])
            .next_threshold(SigningThreshold::Simple(0))
            .protocol(ProtocolGenusVersion::Keri20)
            .build()?;
        let kel = genus_1()
            .verify_kel_stream(&sign_frame_at_indices(&icp, &[(&first, 0), (&second, 1)])?)?;
        Ok(Self {
            first,
            second,
            prefix: icp.said().clone(),
            kel,
        })
    }

    /// A reply dated `datetime`, signed by both keys as the inception.
    fn request(&self, datetime: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let body = keri20_end_role_reply(&self.prefix.to_qb64(), datetime)?;
        let group = SigningEstablishment {
            prefix: &self.prefix,
            sn: 0,
            said: &self.prefix,
            keys: &[&self.first, &self.second],
        }
        .group(&body)?;
        signed_by_groups(&body, &[group])
    }
}

#[test]
#[cfg_attr(miri, ignore)]
fn reply_version_orders_by_establishment_before_datetime() -> TestOutcome {
    let corpus_reply = field(&KERI10_ROWS, "rpy_end_add", "signed")?;
    let corpus_state = signer_state(&KERI10_ROWS, "rpy_end_add")?;
    let older_in_time_but_later_established = genus_1().judge_discovery_reply(
        corpus_reply.as_bytes(),
        ReplyEvidence {
            historical_signer: Some(&corpus_state),
            accepted_subject: None,
            previous: Some(ReplyVersion {
                establishment_sn: 1,
                utc_nanos: END_ADD_UTC_NANOS - 1,
            }),
        },
    );
    assert!(
        matches!(
            older_in_time_but_later_established,
            Err(VerifyError::Discovery(DiscoveryError::Stale))
        ),
        "{older_in_time_but_later_established:?}"
    );

    let first = ed25519_key(0x51)?;
    let second = ed25519_key(0x52)?;
    let icp = inception(&first, &second)?;
    let prefix = icp.identifier().ok_or("inception has no identifier")?;
    let rot = rotation(&prefix, icp.said(), 1, &second, &ed25519_key(0x53)?)?;
    let rotated = genus_1().verify_kel_stream(&stream(&[
        &sign_frame(&icp, &first)?,
        &sign_frame(&rot, &second)?,
    ]))?;
    let body = keri10_end_role_reply(&icp.said().to_qb64(), "2026-10-01T00:00:01.000000+00:00")?;
    let reply = signed_by_groups(
        &body,
        &[SigningEstablishment {
            prefix: icp.said(),
            sn: 1,
            said: rot.said(),
            keys: &[&second],
        }
        .group(&body)?],
    )?;
    let judge = |previous: ReplyVersion| {
        genus_1().judge_discovery_reply(
            &reply,
            ReplyEvidence {
                historical_signer: Some(rotated.snapshot()),
                accepted_subject: None,
                previous: Some(previous),
            },
        )
    };

    assert_eq!(
        judge(ReplyVersion {
            establishment_sn: 0,
            utc_nanos: END_ADD_UTC_NANOS + 1_000_000_000,
        })?,
        DiscoveryVerdict::Authenticated(ReplyVersion {
            establishment_sn: 1,
            utc_nanos: END_ADD_UTC_NANOS,
        })
    );
    let later_established = judge(ReplyVersion {
        establishment_sn: 2,
        utc_nanos: END_ADD_UTC_NANOS - 1_000_000_000,
    });
    assert!(
        matches!(
            later_established,
            Err(VerifyError::Discovery(DiscoveryError::Stale))
        ),
        "{later_established:?}"
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn keri20_logs_query_names_its_requester_and_rejects_another_sender() -> TestOutcome {
    let state = signer_state(&KERI20_ROWS, "qry_kel")?;
    let signed = field(&KERI20_ROWS, "qry_kel", "signed")?;

    let awaiting = genus_2().authenticate_logs_query(signed.as_bytes(), None);
    assert!(
        matches!(
            awaiting,
            Err(VerifyError::Discovery(DiscoveryError::MissingSignerState))
        ),
        "{awaiting:?}"
    );

    let query = genus_2().authenticate_logs_query(signed.as_bytes(), Some(&state))?;
    assert_eq!(&query.requester, state.view().prefix());
    assert_eq!(&query.target, state.view().prefix());
    assert_eq!(query.from_sn, 0);

    let mismatched = genus_2().authenticate_logs_query(
        field(&KERI20_ROWS, "qry_sender_mismatch", "signed")?.as_bytes(),
        Some(&state),
    );
    assert!(
        matches!(
            mismatched,
            Err(VerifyError::Discovery(DiscoveryError::SenderMismatch))
        ),
        "{mismatched:?}"
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn logs_query_with_a_forged_signature_or_another_route_is_rejected() -> TestOutcome {
    let state = signer_state(&KERI10_ROWS, "qry_kel")?;

    let forged = genus_1().authenticate_logs_query(
        &regrafted(&KERI10_ROWS, "qry_kel", "rpy_end_add")?,
        Some(&state),
    );
    assert!(
        matches!(
            forged,
            Err(VerifyError::Discovery(DiscoveryError::BadSignature))
        ),
        "{forged:?}"
    );

    let mut other_route = keri10_key_state_query(KERI10_SIGNER)?;
    other_route.extend_from_slice(attachments_of(&KERI10_ROWS, "qry_kel")?.as_bytes());
    let reply = field(&KERI10_ROWS, "rpy_end_add", "signed")?;
    for not_a_logs_query in [other_route.as_slice(), reply.as_bytes()] {
        let outcome = genus_1().authenticate_logs_query(not_a_logs_query, Some(&state));
        assert!(
            matches!(
                outcome,
                Err(VerifyError::Discovery(DiscoveryError::UnsupportedRoute))
            ),
            "{outcome:?}"
        );
    }
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn keri20_exchange_message_verifies_only_for_the_sender_it_names() -> TestOutcome {
    let signer = ed25519_key(0x34)?;
    let inception_body = field(&KERI20_ROWS, "exn_apply", "signer_est_raw")?;
    let kel = genus_2().verify_kel_stream(&sign_genus_2_frame(
        inception_body.as_bytes(),
        &[(&signer, 0)],
    )?)?;

    let verified = genus_2().verify_signed_message_against(
        &kel,
        field(&KERI20_ROWS, "exn_apply", "signed")?.as_bytes(),
    )?;
    assert_eq!(verified.signer_aid(), kel.state().prefix());
    assert_eq!(
        verified.envelope_said().to_qb64(),
        "EN8rvLcZc7bPmr9ONzOLtYP2ejbcqWWv6m4Ef_Ap_eaN"
    );
    assert_eq!(verified.route(), "/ipex/apply");
    assert_eq!(verified.datetime(), "2026-10-01T00:00:03.000000+00:00");
    assert_eq!(verified.verified_signature_count(), 1);

    let another_sender = genus_2().verify_signed_message_against(
        &kel,
        field(&KERI20_ROWS, "exn_sender_mismatch", "signed")?.as_bytes(),
    );
    assert!(
        matches!(
            another_sender,
            Err(VerifyError::Exchange(ExchangeError::SenderMismatch))
        ),
        "{another_sender:?}"
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn signer_group_naming_another_establishment_than_the_senders_current_one_is_refused() -> TestOutcome
{
    let state = signer_state(&KERI20_ROWS, "rpy_end_add")?;
    let policy = KramPolicy::try_from(WINDOWS)?;
    let now = at("2026-10-01T00:00:01.000000+00:00")?;
    let prefix = field(&KERI20_ROWS, "rpy_end_add", "sender")?;
    let another_said = "ENBU4_g3Q-xNlBQifwUCDOdsIvoGk4cfGU3NU9RnWsxQ";
    let later_sn = with_attachment_text(
        &KERI20_ROWS,
        "rpy_end_add",
        &format!("{prefix}MAAA"),
        &format!("{prefix}MAAB"),
    )?;
    let other_event = with_attachment_text(
        &KERI20_ROWS,
        "rpy_end_add",
        &format!("MAAA{prefix}"),
        &format!("MAAA{another_said}"),
    )?;

    for tampered in [&later_sn, &other_event] {
        let outcome =
            genus_2().judge_request_timeliness(tampered, timeliness(&policy, now, Some(&state)));
        assert!(
            matches!(
                outcome,
                Err(VerifyError::RequestFraming(
                    RequestFramingError::SignerStateMismatch
                ))
            ),
            "{outcome:?}"
        );

        let awaiting = genus_2().judge_request_timeliness(tampered, timeliness(&policy, now, None));
        assert!(
            matches!(
                awaiting,
                Err(VerifyError::Timeliness(KramError::MissingSenderState))
            ),
            "{awaiting:?}"
        );
    }

    let another_identifier = signer_state(&KERI10_ROWS, "rpy_end_add")?;
    let outcome = genus_2().judge_request_timeliness(
        field(&KERI20_ROWS, "rpy_end_add", "signed")?.as_bytes(),
        timeliness(&policy, now, Some(&another_identifier)),
    );
    assert!(
        matches!(
            outcome,
            Err(VerifyError::Timeliness(KramError::SenderStateMismatch))
        ),
        "{outcome:?}"
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn exchange_request_is_held_to_its_transaction_window() -> TestOutcome {
    let signed = field(&KERI20_ROWS, "rpy_end_add", "signed")?;
    let state = signer_state(&KERI20_ROWS, "rpy_end_add")?;
    let policy = KramPolicy::try_from(WINDOWS)?;
    let datetime = at("2026-10-01T00:00:01.000000+00:00")?;
    let judge = |started: UtcTimestamp| {
        genus_2().judge_request_timeliness(
            signed.as_bytes(),
            TimelinessEvidence {
                transaction: KramTransaction::Exchange { started },
                ..timeliness(&policy, datetime, Some(&state))
            },
        )
    };

    assert_eq!(judge(datetime)?.datetime, datetime);
    assert_eq!(
        judge(at("2026-09-30T23:55:01.000000+00:00")?)?.datetime,
        datetime
    );

    let opened_too_early = at("2026-09-30T23:55:00.999999+00:00")?;
    let after_close = judge(opened_too_early);
    let closed = at("2026-10-01T00:00:00.999999+00:00")?;
    assert!(
        matches!(
            &after_close,
            Err(VerifyError::Timeliness(KramError::OutsideExchange { datetime: seen, started, closes }))
                if *seen == datetime && *started == opened_too_early && *closes == closed
        ),
        "{after_close:?}"
    );

    let opens_later = at("2026-10-01T00:00:01.000001+00:00")?;
    let before_start = judge(opens_later);
    let closes_later = at("2026-10-01T00:05:01.000001+00:00")?;
    assert!(
        matches!(
            &before_start,
            Err(VerifyError::Timeliness(KramError::OutsideExchange { datetime: seen, started, closes }))
                if *seen == datetime && *started == opens_later && *closes == closes_later
        ),
        "{before_start:?}"
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn multi_key_sender_is_held_to_the_long_lag() -> TestOutcome {
    let sender = TwoKeySender::incept()?;
    let request = sender.request("2026-10-01T00:00:01.000000+00:00")?;
    let policy = KramPolicy::try_from(WINDOWS)?;
    let judge = |now: &str| -> Result<_, Box<dyn std::error::Error>> {
        Ok(genus_1().judge_request_timeliness(
            &request,
            timeliness(&policy, at(now)?, Some(sender.kel.snapshot())),
        ))
    };

    assert_eq!(
        judge("2026-10-01T00:01:02.000000+00:00")??,
        KramAcceptance {
            datetime: at("2026-10-01T00:00:01.000000+00:00")?,
            auth: KramAuth::MultiKey,
            lag: Duration::from_secs(60),
        }
    );

    let expired = judge("2026-10-01T00:01:02.000001+00:00")?;
    let earliest = at("2026-10-01T00:00:01.000001+00:00")?;
    assert!(
        matches!(
            &expired,
            Err(VerifyError::Timeliness(KramError::TooOld { earliest: bound, .. }))
                if *bound == earliest
        ),
        "{expired:?}"
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn request_signatures_are_charged_against_the_verification_budget() -> TestOutcome {
    let sender = TwoKeySender::incept()?;
    let request = sender.request("2026-10-01T00:00:01.000000+00:00")?;
    let policy = KramPolicy::try_from(WINDOWS)?;
    let evidence = timeliness(
        &policy,
        at("2026-10-01T00:00:01.000000+00:00")?,
        Some(sender.kel.snapshot()),
    );

    let one_signature =
        Verifier::new(VerificationPolicy::standard().max_signature_verifications(1));
    let over_budget = one_signature.judge_request_timeliness(&request, evidence);
    assert!(
        matches!(
            over_budget,
            Err(VerifyError::SignatureVerificationLimitExceeded { limit: 1 })
        ),
        "{over_budget:?}"
    );

    let two_signatures =
        Verifier::new(VerificationPolicy::standard().max_signature_verifications(2));
    assert_eq!(
        two_signatures
            .judge_request_timeliness(&request, evidence)?
            .auth,
        KramAuth::MultiKey
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn request_carrying_two_signer_groups_names_no_single_signer() -> TestOutcome {
    let sender = TwoKeySender::incept()?;
    let body = keri20_end_role_reply(&sender.prefix.to_qb64(), "2026-10-01T00:00:01.000000+00:00")?;
    let establishment = SigningEstablishment {
        prefix: &sender.prefix,
        sn: 0,
        said: &sender.prefix,
        keys: &[&sender.first, &sender.second],
    };
    let request = signed_by_groups(
        &body,
        &[establishment.group(&body)?, establishment.group(&body)?],
    )?;
    let policy = KramPolicy::try_from(WINDOWS)?;

    let outcome = genus_1().judge_request_timeliness(
        &request,
        timeliness(
            &policy,
            at("2026-10-01T00:00:01.000000+00:00")?,
            Some(sender.kel.snapshot()),
        ),
    );

    assert!(
        matches!(
            outcome,
            Err(VerifyError::RequestFraming(
                RequestFramingError::AmbiguousSigner
            ))
        ),
        "{outcome:?}"
    );
    Ok(())
}

/// A single-key identifier, its key and its verified log.
struct Authorizer {
    key: ControllerKey,
    prefix: Said<'static>,
    kel: VerifiedKel,
}

impl Authorizer {
    fn incept(seed_byte: u8) -> Result<Self, Box<dyn std::error::Error>> {
        let key = ed25519_key(seed_byte)?;
        let icp = inception(&key, &ed25519_key(seed_byte.wrapping_add(1))?)?;
        let kel = genus_1().verify_kel_stream(&sign_frame(&icp, &key)?)?;
        Ok(Self {
            key,
            prefix: icp.said().clone(),
            kel,
        })
    }

    fn identifier(&self) -> Identifier<'static> {
        Identifier::SelfAddressing(self.prefix.clone())
    }

    /// `body` signed by this identifier's key as its inception.
    fn signed(&self, body: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let group = SigningEstablishment {
            prefix: &self.prefix,
            sn: 0,
            said: &self.prefix,
            keys: &[&self.key],
        }
        .group(body)?;
        signed_by_groups(body, &[group])
    }

    /// Judge `signed_reply` against this identifier's state, nothing accepted before it.
    fn judges(&self, signed_reply: &[u8]) -> Result<EndpointRoleAuthorization, VerifyError> {
        genus_1().judge_endpoint_role_reply(signed_reply, Some(self.kel.snapshot()), |_| None)
    }
}

const ADD_ROLE: &str = "/end/role/add";
const CUT_ROLE: &str = "/end/role/cut";
const MAILBOX_ROLE: &str = "mailbox";
const END_ADD_DATETIME: &str = "2026-10-01T00:00:01.000000+00:00";

/// KERI 1.0 reply on `route` in which `controller` names `endpoint` in `role`.
struct EndpointRoleReply<'t> {
    route: &'t str,
    controller: &'t Authorizer,
    role: &'t str,
    endpoint: &'t Authorizer,
}

impl EndpointRoleReply<'_> {
    fn body(&self) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let (route, role) = (self.route, self.role);
        let controller = self.controller.prefix.to_qb64();
        let endpoint = self.endpoint.prefix.to_qb64();
        sealed_body(|size, said| {
            Ok(format!(
                r#"{{"v":"KERI10JSON{size:06x}_","t":"rpy","d":"{said}","dt":"{END_ADD_DATETIME}","r":"{route}","a":{{"cid":"{controller}","role":"{role}","eid":"{endpoint}"}}}}"#
            ))
        })
    }
}

#[test]
fn endpoint_role_reply_states_who_authorized_whom_in_which_role_and_when() -> TestOutcome {
    let controller = Authorizer::incept(0x71)?;
    let endpoint = Authorizer::incept(0x73)?;
    let body = EndpointRoleReply {
        route: ADD_ROLE,
        controller: &controller,
        role: MAILBOX_ROLE,
        endpoint: &endpoint,
    }
    .body()?;

    let authorization = controller.judges(&controller.signed(&body)?)?;

    assert_eq!(authorization.controller(), &controller.identifier());
    assert_eq!(authorization.endpoint(), &endpoint.identifier());
    assert_eq!(authorization.role(), MAILBOX_ROLE);
    assert_eq!(authorization.standing(), EndpointRoleStanding::Authorized);
    assert_eq!(
        authorization.version(),
        ReplyVersion {
            establishment_sn: 0,
            utc_nanos: END_ADD_UTC_NANOS,
        }
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn endpoint_role_cut_reply_states_the_authorization_withdrawn() -> TestOutcome {
    let controller = Authorizer::incept(0x71)?;
    let endpoint = Authorizer::incept(0x73)?;
    let body = EndpointRoleReply {
        route: CUT_ROLE,
        controller: &controller,
        role: MAILBOX_ROLE,
        endpoint: &endpoint,
    }
    .body()?;

    let authorization = controller.judges(&controller.signed(&body)?)?;

    assert_eq!(authorization.controller(), &controller.identifier());
    assert_eq!(authorization.endpoint(), &endpoint.identifier());
    assert_eq!(authorization.standing(), EndpointRoleStanding::Withdrawn);
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn endpoint_role_reply_signed_by_the_endpoint_it_names_is_refused() -> TestOutcome {
    let controller = Authorizer::incept(0x71)?;
    let endpoint = Authorizer::incept(0x73)?;
    let body = EndpointRoleReply {
        route: ADD_ROLE,
        controller: &controller,
        role: MAILBOX_ROLE,
        endpoint: &endpoint,
    }
    .body()?;

    let outcome = endpoint.judges(&endpoint.signed(&body)?);

    assert!(
        matches!(
            outcome,
            Err(VerifyError::Discovery(DiscoveryError::WrongSigner))
        ),
        "{outcome:?}"
    );
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn endpoint_role_reply_awaits_its_controllers_state_and_is_stale_once_accepted() -> TestOutcome {
    let controller = Authorizer::incept(0x71)?;
    let endpoint = Authorizer::incept(0x73)?;
    let body = EndpointRoleReply {
        route: ADD_ROLE,
        controller: &controller,
        role: MAILBOX_ROLE,
        endpoint: &endpoint,
    }
    .body()?;
    let signed = controller.signed(&body)?;
    let accepted = ReplyVersion {
        establishment_sn: 0,
        utc_nanos: END_ADD_UTC_NANOS,
    };
    let after = |previous: ReplyVersion| {
        genus_1()
            .judge_endpoint_role_reply(&signed, Some(controller.kel.snapshot()), |_| Some(previous))
    };

    let awaiting = genus_1().judge_endpoint_role_reply(&signed, None, |_| None);
    let replayed = after(accepted);
    let newer = after(ReplyVersion {
        utc_nanos: END_ADD_UTC_NANOS - 1,
        ..accepted
    })?;

    assert!(
        matches!(
            awaiting,
            Err(VerifyError::Discovery(DiscoveryError::MissingSignerState))
        ),
        "{awaiting:?}"
    );
    assert!(
        matches!(replayed, Err(VerifyError::Discovery(DiscoveryError::Stale))),
        "{replayed:?}"
    );
    assert_eq!(newer.version(), accepted);
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn endpoint_role_replay_marker_is_looked_up_by_what_the_reply_claims() -> TestOutcome {
    let controller = Authorizer::incept(0x71)?;
    let endpoint = Authorizer::incept(0x73)?;
    let body = EndpointRoleReply {
        route: ADD_ROLE,
        controller: &controller,
        role: MAILBOX_ROLE,
        endpoint: &endpoint,
    }
    .body()?;
    let signed = controller.signed(&body)?;
    let accepted = ReplyVersion {
        establishment_sn: 0,
        utc_nanos: END_ADD_UTC_NANOS,
    };
    // The marker a directory holds for one (controller, role, endpoint) and for no other.
    let held_for = |held_controller: &Authorizer, held_role: &'static str, held: &Authorizer| {
        let (held_controller, held) = (held_controller.identifier(), held.identifier());
        move |claim: &EndpointRoleClaim<'_>| {
            (claim.controller() == &held_controller
                && claim.role() == held_role
                && claim.endpoint() == &held)
                .then_some(accepted)
        }
    };
    let judged = |previous| {
        genus_1().judge_endpoint_role_reply(&signed, Some(controller.kel.snapshot()), previous)
    };

    let same_entry = judged(held_for(&controller, MAILBOX_ROLE, &endpoint));
    let other_controller = judged(held_for(&endpoint, MAILBOX_ROLE, &endpoint))?;
    let other_role = judged(held_for(&controller, "watcher", &endpoint))?;
    let other_endpoint = judged(held_for(&controller, MAILBOX_ROLE, &controller))?;

    assert!(
        matches!(
            same_entry,
            Err(VerifyError::Discovery(DiscoveryError::Stale))
        ),
        "{same_entry:?}"
    );
    assert_eq!(other_controller.version(), accepted);
    assert_eq!(other_role.version(), accepted);
    assert_eq!(other_endpoint.version(), accepted);
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn reply_on_another_discovery_route_is_no_endpoint_role_authorization() -> TestOutcome {
    let state = signer_state(&KERI10_ROWS, "rpy_end_add")?;

    for case in ["rpy_loc_scheme", "rpy_ksn", "rpy_oobi_untrusted"] {
        let outcome = genus_1().judge_endpoint_role_reply(
            field(&KERI10_ROWS, case, "signed")?.as_bytes(),
            Some(&state),
            |_| None,
        );
        assert!(
            matches!(
                outcome,
                Err(VerifyError::Discovery(DiscoveryError::UnsupportedRoute))
            ),
            "{case}: {outcome:?}"
        );
    }
    Ok(())
}

#[test]
#[cfg_attr(miri, ignore)]
fn endpoint_role_reply_naming_no_role_is_refused_as_malformed() -> TestOutcome {
    let controller = Authorizer::incept(0x71)?;
    let endpoint = Authorizer::incept(0x73)?;
    let body = EndpointRoleReply {
        route: ADD_ROLE,
        controller: &controller,
        role: "",
        endpoint: &endpoint,
    }
    .body()?;

    let outcome = controller.judges(&controller.signed(&body)?);

    let Err(VerifyError::EndpointRoleWire(source)) = outcome else {
        return Err(format!("a reply naming no role answered {outcome:?}").into());
    };
    assert!(
        matches!(
            *source,
            CodecError::Deserialize(DeserializeError::NonCanonical {
                offset: 0,
                expected: "nonempty endpoint role",
                found: Some(b'{'),
            })
        ),
        "{source:?}"
    );
    Ok(())
}
