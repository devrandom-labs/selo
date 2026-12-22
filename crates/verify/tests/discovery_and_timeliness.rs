//! Signed routed messages: BADA discovery replies, `/logs` queries, and KRAM
//! request timeliness.
//!
//! `corpus/discovery/v1.jsonl` (KERI 1.0, genus 1.00) and `v2.jsonl` (KERI 2.00,
//! genus 2.00) are keripy-signed query and reply frames with the signer's
//! establishment event beside each row.

use core::time::Duration;
use std::sync::LazyLock;

use cesr::core::version::CesrVersion;
use keri::{
    DiscoveryError, DiscoveryVerdict, KeyStateSnapshot, KramAcceptance, KramAuth, KramError,
    KramPolicy, KramTransaction, KramWindows, Rejection, ReplyVersion, UtcTimestamp,
};
use keri_codec::{Deserialize, JsonLimits};
use keri_events::KeriEvent;
use selo_verify::{
    ReplyEvidence, RequestFramingError, TimelinessEvidence, VerificationPolicy, Verifier,
    VerifyError,
};
use serde_json::Value;

type TestOutcome = Result<(), Box<dyn std::error::Error>>;

static KERI10_ROWS: LazyLock<Vec<Value>> =
    LazyLock::new(|| rows(include_str!("corpus/discovery/v1.jsonl")));
static KERI20_ROWS: LazyLock<Vec<Value>> =
    LazyLock::new(|| rows(include_str!("corpus/discovery/v2.jsonl")));

/// Unix nanoseconds of `2026-10-01T00:00:01.000000+00:00`, the `dt` of both
/// `rpy_end_add` rows.
const END_ADD_UTC_NANOS: i128 = 1_790_812_801_000_000_000;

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
