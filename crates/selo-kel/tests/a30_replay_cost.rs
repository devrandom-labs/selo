//! Explicit A30 measurement of full accepted-KEL replay cost.
#![allow(
    clippy::print_stdout,
    reason = "ignored measurement prints the observed latency rather than asserting a timing threshold"
)]

use std::error::Error;
use std::hint::black_box;
use std::num::NonZeroU32;
use std::time::Instant;

use bytes::Bytes;
use cesr::core::indexer::code::IndexMode;
use cesr::core::matter::code::{DigestCode, VerKeyCode};
use cesr::crypto::{Ed25519, KeyPair, digest};
use cesr_stream::group::ControllerIdxSigs;
use futures::executor::block_on;
use keri_codec::{InceptionBuilder, InteractionBuilder, SerializedEvent};
use keri_events::{Digest, Identifier, VerifyingKey};
use mnesis::Version;
use mnesis_fjall::FjallStore;
use mnesis_store::envelope::{PendingBatch, pending_envelope};
use mnesis_store::{RawEventStore, SchemaVersion, StreamKey};
use selo_kel::{KelReplayAudit, audit_kel};
use selo_naming::Aid;

fn signed(event: &SerializedEvent, key: &KeyPair<Ed25519>) -> Result<Vec<u8>, Box<dyn Error>> {
    let signature = key.sign_indexed(event.as_bytes(), 0, IndexMode::Both)?;
    let group = ControllerIdxSigs::from_indexed_signatures(&[signature])?;
    Ok(event.frame_v1(&group, None)?)
}

#[test]
#[ignore = "run explicitly to measure full verified KEL replay on this host"]
fn accepted_kel_replay_cost_by_history_length() -> Result<(), Box<dyn Error>> {
    block_on(async {
        let directory = tempfile::tempdir()?;
        let store = FjallStore::builder(directory.path()).open()?;
        let key = KeyPair::<Ed25519>::from_seed_bytes(&[0x76; 32]);
        let next = KeyPair::<Ed25519>::from_seed_bytes(&[0x77; 32]);
        let verfer = VerifyingKey::from_matter(key.verfer(VerKeyCode::Ed25519)?.into_static());
        let next_verfer =
            VerifyingKey::from_matter(next.verfer(VerKeyCode::Ed25519)?.into_static());
        let commitment =
            Digest::from_matter(digest(DigestCode::Blake3_256, &next_verfer.to_qb64b())?);
        let inception = InceptionBuilder::new()
            .keys(vec![verfer])
            .next_keys(vec![commitment])
            .build()?;
        let prefix = inception.identifier().ok_or("missing inception AID")?;
        let aid = Aid::new(match &prefix {
            Identifier::Basic(value) => value.to_qb64(),
            Identifier::SelfAddressing(value) => value.to_qb64(),
        })?;
        let mut prior = inception.said().clone().into_static();
        let kel_key = StreamKey::from_bytes([b"selo/kel/".as_slice(), aid.as_ref()].concat());
        let mut previous = None;
        for index in 0..1024usize {
            let wire = if index == 0 {
                signed(&inception, &key)?
            } else {
                let event = InteractionBuilder::new()
                    .prefix(prefix.clone())
                    .prior_event_said(prior)
                    .sn(u128::try_from(index)?)
                    .build()?;
                prior = event.said().clone().into_static();
                signed(&event, &key)?
            };
            let version = Version::new(u64::try_from(index + 1)?)
                .ok_or("KEL measurement storage version overflow")?;
            let row = pending_envelope(version)
                .event_type("selo.kel.accepted")
                .payload(Bytes::from(wire))
                .schema_version(SchemaVersion::new(NonZeroU32::MIN))
                .build()?;
            store
                .append(&kel_key, previous, PendingBatch::of(&row))
                .await?;
            previous = Some(version);
            if [1usize, 16, 64, 256, 1024].contains(&(index + 1)) {
                let mut samples = Vec::with_capacity(11);
                for _ in 0..11 {
                    let start = Instant::now();
                    let result = audit_kel(&store, aid.clone()).await?;
                    let root = match black_box(result) {
                        KelReplayAudit::Accepted(root) => root,
                        KelReplayAudit::Quarantined(rejected) => {
                            return Err(
                                format!("generated KEL rejected: {:?}", rejected.reason).into()
                            );
                        }
                    };
                    assert_eq!(root.version(), previous);
                    samples.push(start.elapsed().as_nanos());
                }
                samples.sort_unstable();
                println!(
                    "a30_kel_replay facts={} median_ns={}",
                    index + 1,
                    samples[5]
                );
            }
        }
        Ok(())
    })
}
