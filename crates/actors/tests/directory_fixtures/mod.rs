//! A root controller that signs endpoint-role replies under its current establishment event,
//! and its directory as one registrar keeps it.
#![allow(
    dead_code,
    reason = "each integration test binary uses a different subset of these fixtures"
)]

use std::num::NonZeroU32;

use bytes::{Bytes, BytesMut};
use cesr::core::counter::CounterCodeV1;
use cesr::core::matter::builder::MatterBuilder;
use cesr::core::matter::code::{DigestCode, MatterCode};
use cesr::crypto::digest;
use cesr_stream::encode::EncodeCount;
use cesr_stream::group::{ControllerIdxSigs, TransIdxSigGroups};
use cesr_stream::version::{CesrEncode, V1};
use keri::KeyStateSnapshot;
use keri_events::{Identifier, Said};
use mnesis::{AggregateState, Events, Handle};
use selo_actors::{
    BadaDirectoryEntity, BadaDirectoryEvent, BadaDirectoryState, BadaRejection,
    DirectoryEntryLimit, PublishDirectoryGrant, WitnessAdmissionPolicy,
};
use selo_core::{CesrFrame, ControllerAid};

use crate::kel_fixtures::{
    ControllerKey, FixtureError, RotationSpec, WitnessSet, WitnessedLog, controller_key, inception,
    rotation, signed_frame, subject_of, witness_key,
};

/// Route on which a controller grants an endpoint a role.
pub(crate) const ADD: &str = "/end/role/add";
/// Route on which a controller takes a role back from an endpoint.
pub(crate) const CUT: &str = "/end/role/cut";

/// Most endpoints the fixture directory keeps unless a test sets its own limit.
const ROOMY_ENTRY_LIMIT: NonZeroU32 = NonZeroU32::MAX;

/// Nanoseconds since the Unix epoch at `second` seconds past `2026-10-01T00:00:00Z`.
pub(crate) fn utc_nanos_at(second: u8) -> i128 {
    1_790_812_800_000_000_000 + i128::from(second) * 1_000_000_000
}

/// The establishment event a controller currently signs under.
struct Establishment {
    sn: u16,
    said: Said<'static>,
    key: ControllerKey,
}

/// A root controller: its key event log as a witness keeps it, and the key of its latest
/// establishment event.
pub(crate) struct RootController {
    pub(crate) aid: ControllerAid,
    seed_byte: u8,
    establishment: Establishment,
    log: WitnessedLog,
}

impl RootController {
    /// Incept a witnessless single-key controller from keys seeded at `seed_byte`.
    pub(crate) fn incept(seed_byte: u8) -> Result<Self, FixtureError> {
        let (current, next) = (
            controller_key(seed_byte)?,
            controller_key(seed_byte.wrapping_add(1))?,
        );
        let icp = inception(&current, &next, WitnessSet::none())?;
        let aid = subject_of(&icp);
        let mut log = WitnessedLog::new(
            aid.clone(),
            &witness_key(250)?,
            WitnessAdmissionPolicy::AcceptAnyValidEvent,
        );
        log.submit(&signed_frame(&icp, &current, &[])?)?;
        Ok(Self {
            aid,
            seed_byte,
            establishment: Establishment {
                sn: 0,
                said: icp.said().clone(),
                key: current,
            },
            log,
        })
    }

    /// Rotate to the pre-committed key, which then signs this controller's replies.
    pub(crate) fn rotate(&mut self) -> Result<(), FixtureError> {
        let sn = self
            .establishment
            .sn
            .checked_add(1)
            .ok_or("too many rotations")?;
        let revealed = controller_key(self.seed_byte.wrapping_add(u8::try_from(sn)?))?;
        let next = controller_key(
            self.seed_byte
                .wrapping_add(u8::try_from(sn)?)
                .wrapping_add(1),
        )?;
        let rot = rotation(RotationSpec {
            subject: &self.aid,
            prior: &self.establishment.said,
            sn: u128::from(sn),
            revealed: &revealed,
            next: &next,
            prior_witnesses: vec![],
            removed_witnesses: vec![],
            witness_threshold: 0,
        })?;
        self.log.submit(&signed_frame(&rot, &revealed, &[])?)?;
        self.establishment = Establishment {
            sn,
            said: rot.said().clone(),
            key: revealed,
        };
        Ok(())
    }

    /// The key state a witness holds for this controller.
    pub(crate) fn key_state(&self) -> Result<KeyStateSnapshot, FixtureError> {
        Ok(self
            .log
            .state
            .key_state()
            .cloned()
            .ok_or("the controller has no committed inception")?)
    }

    /// The identifier a reply names this controller by.
    pub(crate) fn identifier(&self) -> Identifier<'static> {
        self.aid.as_identifier().clone()
    }

    /// The SAID of this controller's inception, which is its identifier.
    fn prefix(&self) -> Result<Said<'static>, FixtureError> {
        match self.aid.as_identifier() {
            Identifier::SelfAddressing(said) => Ok(said.clone()),
            Identifier::Basic(_) => Err("a root controller is self-addressing".into()),
        }
    }

    /// `body` with this controller's signature under its current establishment event.
    pub(crate) fn signs(&self, body: &[u8]) -> Result<CesrFrame, FixtureError> {
        let signature = self.establishment.key.sign_indexed(body, 0)?;
        let sequence = MatterBuilder::new()
            .with_code(MatterCode::Salt128)
            .with_raw(u128::from(self.establishment.sn).to_be_bytes().to_vec())?
            .build()?;
        let group = TransIdxSigGroups::from_groups(&[(
            MatterBuilder::new().from_qualified_base64(self.prefix()?.to_qb64b())?,
            MatterBuilder::new().from_qualified_base64(sequence.to_qb64b())?,
            self.establishment.said.as_matter().clone(),
            ControllerIdxSigs::from_indexed_signatures(std::slice::from_ref(&signature))?,
        )])?;
        let mut attachments = BytesMut::new();
        CesrEncode::<V1>::encode_cesr(&group, &mut attachments)?;
        let quadlets = u32::try_from(attachments.len().div_euclid(4))?;
        let mut wire = body.to_vec();
        wire.extend_from_slice(&CounterCodeV1::AttachmentGroup.encode_count_auto(quadlets)?);
        wire.extend_from_slice(&attachments);
        Ok(CesrFrame::new(Bytes::from(wire))?)
    }

    /// This controller's signed reply on `route` naming `endpoint` in `role`, dated `second`
    /// seconds past `2026-10-01T00:00:00Z`.
    pub(crate) fn replies(
        &self,
        route: &str,
        role: &str,
        endpoint: &Identifier<'_>,
        second: u8,
    ) -> Result<CesrFrame, FixtureError> {
        self.signs(&endpoint_role_body(
            route,
            &self.identifier(),
            role,
            endpoint,
            second,
        )?)
    }
}

fn qb64(identifier: &Identifier<'_>) -> String {
    match identifier {
        Identifier::Basic(prefix) => prefix.to_qb64(),
        Identifier::SelfAddressing(said) => said.to_qb64(),
    }
}

/// KERI 1.0 reply body on `route` in which `controller` names `endpoint` in `role`, stating
/// its own size and carrying its own `BLAKE3-256` SAID.
pub(crate) fn endpoint_role_body(
    route: &str,
    controller: &Identifier<'_>,
    role: &str,
    endpoint: &Identifier<'_>,
    second: u8,
) -> Result<Vec<u8>, FixtureError> {
    let (controller, endpoint) = (qb64(controller), qb64(endpoint));
    let render = |size: usize, said: &str| {
        format!(
            r#"{{"v":"KERI10JSON{size:06x}_","t":"rpy","d":"{said}","dt":"2026-10-01T00:00:{second:02}.000000+00:00","r":"{route}","a":{{"cid":"{controller}","role":"{role}","eid":"{endpoint}"}}}}"#
        )
    };
    let placeholder = "#".repeat(44);
    let size = render(0, &placeholder).len();
    let said = digest(
        DigestCode::Blake3_256,
        render(size, &placeholder).as_bytes(),
    )?
    .to_qb64();
    Ok(render(size, &said).into_bytes())
}

/// One controller's directory as one registrar keeps it: every publication is decided by
/// the aggregate and the decided events are folded into its state.
pub(crate) struct KeptDirectory {
    pub(crate) state: BadaDirectoryState,
    controller: ControllerAid,
    entry_limit: DirectoryEntryLimit,
}

impl KeptDirectory {
    /// The empty directory of `controller`.
    pub(crate) fn of(controller: &RootController) -> Self {
        Self {
            state: BadaDirectoryState::initial(),
            controller: controller.aid.clone(),
            entry_limit: DirectoryEntryLimit::new(ROOMY_ENTRY_LIMIT),
        }
    }

    /// This directory, keeping at most `entries` endpoints.
    pub(crate) const fn keeping_at_most(mut self, entries: NonZeroU32) -> Self {
        self.entry_limit = DirectoryEntryLimit::new(entries);
        self
    }

    /// Decide `reply` against `controller_state` and fold what was decided; the events
    /// decided, in order.
    pub(crate) fn publish(
        &mut self,
        reply: &CesrFrame,
        controller_state: KeyStateSnapshot,
    ) -> Result<Vec<BadaDirectoryEvent>, BadaRejection> {
        let decided = BadaDirectoryEntity::handle(
            &self.state,
            PublishDirectoryGrant {
                controller: self.controller.clone(),
                root_signed_reply: reply.clone(),
                controller_state,
                entry_limit: self.entry_limit,
            },
        )?;
        let events: Vec<BadaDirectoryEvent> =
            decided.iter().flat_map(Events::iter).cloned().collect();
        self.replay(&events);
        Ok(events)
    }

    /// Fold `events` into the directory as a store replaying them would.
    pub(crate) fn replay(&mut self, events: &[BadaDirectoryEvent]) {
        let state = std::mem::replace(&mut self.state, BadaDirectoryState::initial());
        self.state = events.iter().fold(state, BadaDirectoryState::apply);
    }
}
