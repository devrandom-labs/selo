//! What a controller's directory records, withdraws and refuses of the endpoint-role replies
//! its root keys sign, how replies arriving out of order settle, and which mailbox slice the
//! allowlist it keeps gives a sender.

mod directory_fixtures;
mod kel_fixtures;

use std::error::Error;
use std::num::NonZeroU32;

use directory_fixtures::{
    ADD, CUT, KeptDirectory, RootController, endpoint_role_body, utc_nanos_at,
};
use kel_fixtures::{WitnessSet, controller_key, inception, subject_of, witness_key};
use keri::DiscoveryError;
use keri_events::Identifier;
use mnesis::AggregateState;
use mnesis_store::{Json, SerdeFormat};
use proptest::prelude::*;
use proptest::sample::subsequence;
use selo_actors::{
    BadaDirectoryEvent, BadaDirectoryId, BadaDirectoryState, BadaRejection, Cbor, DirectoryGrant,
    DirectoryRecord, DirectoryStanding, DirectoryVersion, MailboxSenderClass,
};
use selo_bombay::{DEVICE_DIRECTORY_ROLE, TRUSTED_MAILBOX_SENDER_ROLE};
use selo_core::{
    CesrFrame, ControllerAid, DeviceNodeAid, EventSaid, RoleIdentifierError, SenderAid, SequenceNo,
};
use selo_verify::VerifyError;

type TestOutcome = Result<(), Box<dyn Error>>;

const ONE_ENTRY: NonZeroU32 = NonZeroU32::MIN;

/// The self-addressing identifier incepted from keys seeded at `seed_byte`.
fn incepted(seed_byte: u8) -> Result<ControllerAid, Box<dyn Error>> {
    Ok(subject_of(&inception(
        &controller_key(seed_byte)?,
        &controller_key(seed_byte.wrapping_add(1))?,
        WitnessSet::none(),
    )?))
}

fn sender(seed_byte: u8) -> Result<SenderAid, Box<dyn Error>> {
    incepted(seed_byte).map(SenderAid::from)
}

fn trusted(sender: &SenderAid) -> DirectoryGrant {
    DirectoryGrant::TrustedMailboxSender(sender.clone())
}

/// The record a directory keeps for `grant` after accepting `reply`, signed under the
/// establishment event at `establishment_sn` and dated `second`.
fn record(
    grant: &DirectoryGrant,
    standing: DirectoryStanding,
    establishment_sn: u128,
    second: u8,
    reply: &CesrFrame,
) -> DirectoryRecord {
    DirectoryRecord {
        grant: grant.clone(),
        standing,
        version: DirectoryVersion {
            establishment_sn: SequenceNo::new(establishment_sn),
            utc_nanos: utc_nanos_at(second),
        },
        root_signed_reply: reply.clone(),
    }
}

/// A root controller, one sender it may allowlist, and its empty directory.
struct Allowlisting {
    root: RootController,
    org: SenderAid,
    directory: KeptDirectory,
}

impl Allowlisting {
    fn begin() -> Result<Self, Box<dyn Error>> {
        let root = RootController::incept(1)?;
        let directory = KeptDirectory::of(&root);
        Ok(Self {
            root,
            org: sender(20)?,
            directory,
        })
    }

    /// The root's reply on `route` about `org` as a trusted mailbox sender, dated `second`.
    fn reply(&self, route: &str, second: u8) -> Result<CesrFrame, Box<dyn Error>> {
        self.root.replies(
            route,
            TRUSTED_MAILBOX_SENDER_ROLE,
            self.org.as_identifier(),
            second,
        )
    }

    /// Publish `reply` against the root's current key state.
    fn publish(&mut self, reply: &CesrFrame) -> Result<Vec<BadaDirectoryEvent>, Box<dyn Error>> {
        let state = self.root.key_state()?;
        Ok(self.directory.publish(reply, state)?)
    }

    /// Publish `reply` against the root's current key state, keeping the refusal typed.
    fn refused(&mut self, reply: &CesrFrame) -> Result<BadaRejection, Box<dyn Error>> {
        let state = self.root.key_state()?;
        match self.directory.publish(reply, state) {
            Err(refusal) => Ok(refusal),
            Ok(decided) => Err(format!("the directory decided {decided:?}").into()),
        }
    }

    fn listed(&self) -> Vec<SenderAid> {
        self.directory
            .state
            .trusted_mailbox_senders()
            .iter()
            .cloned()
            .collect()
    }
}

#[test]
fn root_signed_add_reply_lists_a_trusted_mailbox_sender() -> TestOutcome {
    let mut allowlisting = Allowlisting::begin()?;
    let reply = allowlisting.reply(ADD, 1)?;

    let decided = allowlisting.publish(&reply)?;

    let grant = trusted(&allowlisting.org);
    let recorded = record(&grant, DirectoryStanding::Listed, 0, 1, &reply);
    assert_eq!(
        decided,
        vec![BadaDirectoryEvent::GrantRecorded(recorded.clone())]
    );
    assert_eq!(allowlisting.listed(), vec![allowlisting.org.clone()]);
    assert_eq!(
        allowlisting.directory.state.record_of(&grant),
        Some(&recorded)
    );
    assert_eq!(allowlisting.directory.state.len(), 1);
    Ok(())
}

#[test]
fn root_signed_cut_reply_withdraws_a_listed_sender_and_keeps_its_replay_marker() -> TestOutcome {
    let mut allowlisting = Allowlisting::begin()?;
    allowlisting.publish(&allowlisting.reply(ADD, 1)?)?;
    let cut = allowlisting.reply(CUT, 2)?;

    let decided = allowlisting.publish(&cut)?;

    let grant = trusted(&allowlisting.org);
    let recorded = record(&grant, DirectoryStanding::Withdrawn, 0, 2, &cut);
    assert_eq!(
        decided,
        vec![BadaDirectoryEvent::GrantRecorded(recorded.clone())]
    );
    assert_eq!(allowlisting.listed(), vec![]);
    assert_eq!(
        allowlisting.directory.state.record_of(&grant),
        Some(&recorded)
    );
    assert_eq!(allowlisting.directory.state.len(), 1);
    Ok(())
}

#[test]
fn reply_not_newer_than_the_held_one_is_stale_and_changes_nothing() -> TestOutcome {
    let mut allowlisting = Allowlisting::begin()?;
    let listed = allowlisting.reply(ADD, 1)?;
    allowlisting.publish(&listed)?;
    let cut = allowlisting.reply(CUT, 3)?;
    allowlisting.publish(&cut)?;

    let replayed = allowlisting.refused(&listed)?;
    let older_unseen = allowlisting.refused(&allowlisting.reply(ADD, 2)?)?;
    let same_instant = allowlisting.refused(&allowlisting.reply(ADD, 3)?)?;

    assert!(
        matches!(replayed, BadaRejection::StaleOrReplayed),
        "{replayed:?}"
    );
    assert!(
        matches!(older_unseen, BadaRejection::StaleOrReplayed),
        "{older_unseen:?}"
    );
    assert!(
        matches!(same_instant, BadaRejection::StaleOrReplayed),
        "{same_instant:?}"
    );
    let grant = trusted(&allowlisting.org);
    assert_eq!(
        allowlisting.directory.state.record_of(&grant),
        Some(&record(&grant, DirectoryStanding::Withdrawn, 0, 3, &cut))
    );
    assert_eq!(allowlisting.listed(), vec![]);
    Ok(())
}

#[test]
fn listing_again_after_a_cut_takes_a_newer_reply() -> TestOutcome {
    let mut allowlisting = Allowlisting::begin()?;
    allowlisting.publish(&allowlisting.reply(ADD, 1)?)?;
    allowlisting.publish(&allowlisting.reply(CUT, 2)?)?;
    let relisted = allowlisting.reply(ADD, 3)?;

    let decided = allowlisting.publish(&relisted)?;

    let grant = trusted(&allowlisting.org);
    assert_eq!(
        decided,
        vec![BadaDirectoryEvent::GrantRecorded(record(
            &grant,
            DirectoryStanding::Listed,
            0,
            3,
            &relisted
        ))]
    );
    assert_eq!(allowlisting.listed(), vec![allowlisting.org.clone()]);
    Ok(())
}

#[test]
fn resubmitting_the_reply_the_directory_holds_decides_nothing() -> TestOutcome {
    let mut allowlisting = Allowlisting::begin()?;
    let reply = allowlisting.reply(ADD, 1)?;
    allowlisting.publish(&reply)?;

    let decided = allowlisting.publish(&reply)?;

    assert_eq!(decided, vec![]);
    assert_eq!(allowlisting.listed(), vec![allowlisting.org.clone()]);
    assert_eq!(allowlisting.directory.state.len(), 1);
    Ok(())
}

#[test]
fn reply_signed_by_the_endpoint_it_names_is_refused() -> TestOutcome {
    let mut allowlisting = Allowlisting::begin()?;
    let endpoint = RootController::incept(30)?;
    let self_asserted = endpoint.signs(&endpoint_role_body(
        ADD,
        &allowlisting.root.identifier(),
        TRUSTED_MAILBOX_SENDER_ROLE,
        &endpoint.identifier(),
        1,
    )?)?;

    let refusal = allowlisting.refused(&self_asserted)?;

    assert!(
        matches!(
            refusal,
            BadaRejection::Reply(VerifyError::Discovery(DiscoveryError::WrongSigner))
        ),
        "{refusal:?}"
    );
    assert_eq!(allowlisting.directory.state.len(), 0);
    Ok(())
}

#[test]
fn another_controllers_reply_is_refused_whatever_this_directory_holds() -> TestOutcome {
    let mut allowlisting = Allowlisting::begin()?;
    allowlisting.publish(&allowlisting.reply(ADD, 5)?)?;
    let other = RootController::incept(40)?;
    let foreign = other.replies(
        CUT,
        TRUSTED_MAILBOX_SENDER_ROLE,
        allowlisting.org.as_identifier(),
        1,
    )?;

    let under_its_own_state = allowlisting.directory.publish(&foreign, other.key_state()?);
    let under_this_controllers_state = allowlisting.refused(&foreign)?;

    let Err(BadaRejection::OtherController { named }) = under_its_own_state else {
        return Err(format!("another controller's reply answered {under_its_own_state:?}").into());
    };
    assert_eq!(named, other.identifier());
    assert!(
        matches!(
            under_this_controllers_state,
            BadaRejection::Reply(VerifyError::Discovery(DiscoveryError::SignerStateMismatch))
        ),
        "{under_this_controllers_state:?}"
    );
    assert_eq!(allowlisting.listed(), vec![allowlisting.org.clone()]);
    Ok(())
}

#[test]
fn reply_in_a_role_the_directory_does_not_keep_is_refused() -> TestOutcome {
    let mut allowlisting = Allowlisting::begin()?;
    let mailbox = allowlisting
        .root
        .replies(ADD, "mailbox", allowlisting.org.as_identifier(), 1)?;

    let refusal = allowlisting.refused(&mailbox)?;

    let BadaRejection::UnknownRole { role } = refusal else {
        return Err(format!("a reply in another role answered {refusal:?}").into());
    };
    assert_eq!(role, "mailbox");
    assert_eq!(allowlisting.directory.state.len(), 0);
    Ok(())
}

#[test]
fn device_role_lists_a_device_beside_the_same_identifier_as_a_trusted_sender() -> TestOutcome {
    let mut allowlisting = Allowlisting::begin()?;
    let phone = DeviceNodeAid::incepted_by(&EventSaid::new(
        inception(
            &controller_key(50)?,
            &controller_key(51)?,
            WitnessSet::none(),
        )?
        .said()
        .clone(),
    ));
    let as_device =
        allowlisting
            .root
            .replies(ADD, DEVICE_DIRECTORY_ROLE, phone.as_identifier(), 1)?;
    let as_sender =
        allowlisting
            .root
            .replies(ADD, TRUSTED_MAILBOX_SENDER_ROLE, phone.as_identifier(), 1)?;

    let listed_device = allowlisting.publish(&as_device)?;
    allowlisting.publish(&as_sender)?;

    let grant = DirectoryGrant::Device(phone.clone());
    assert_eq!(
        listed_device,
        vec![BadaDirectoryEvent::GrantRecorded(record(
            &grant,
            DirectoryStanding::Listed,
            0,
            1,
            &as_device
        ))]
    );
    assert_eq!(
        allowlisting.directory.state.devices().collect::<Vec<_>>(),
        vec![&phone]
    );
    assert_eq!(allowlisting.listed(), vec![SenderAid::from(phone)]);
    assert_eq!(allowlisting.directory.state.len(), 2);
    Ok(())
}

#[test]
fn device_role_refuses_an_endpoint_that_is_a_bare_public_key() -> TestOutcome {
    let mut allowlisting = Allowlisting::begin()?;
    let bare_key = Identifier::Basic(witness_key(60)?.prefix());
    let reply = allowlisting
        .root
        .replies(ADD, DEVICE_DIRECTORY_ROLE, &bare_key, 1)?;

    let refusal = allowlisting.refused(&reply)?;

    assert!(
        matches!(
            refusal,
            BadaRejection::Endpoint(RoleIdentifierError::DeviceNotSelfAddressing)
        ),
        "{refusal:?}"
    );
    assert_eq!(allowlisting.directory.state.len(), 0);
    Ok(())
}

#[test]
fn rotation_retires_replies_signed_before_it_and_outranks_their_dates() -> TestOutcome {
    let mut allowlisting = Allowlisting::begin()?;
    allowlisting.publish(&allowlisting.reply(ADD, 5)?)?;
    let signed_before_rotation = allowlisting.reply(CUT, 9)?;
    allowlisting.root.rotate()?;
    let signed_after_rotation = allowlisting.reply(CUT, 1)?;

    let retired = allowlisting.refused(&signed_before_rotation)?;
    let decided = allowlisting.publish(&signed_after_rotation)?;

    assert!(
        matches!(
            retired,
            BadaRejection::Reply(VerifyError::Discovery(DiscoveryError::SignerStateMismatch))
        ),
        "{retired:?}"
    );
    assert_eq!(
        decided,
        vec![BadaDirectoryEvent::GrantRecorded(record(
            &trusted(&allowlisting.org),
            DirectoryStanding::Withdrawn,
            1,
            1,
            &signed_after_rotation
        ))]
    );
    assert_eq!(allowlisting.listed(), vec![]);
    Ok(())
}

#[test]
fn full_directory_refuses_a_new_endpoint_and_still_updates_one_it_holds() -> TestOutcome {
    let mut allowlisting = Allowlisting::begin()?;
    allowlisting.directory = KeptDirectory::of(&allowlisting.root).keeping_at_most(ONE_ENTRY);
    let newcomer = sender(70)?;
    let lists_newcomer = allowlisting.root.replies(
        ADD,
        TRUSTED_MAILBOX_SENDER_ROLE,
        newcomer.as_identifier(),
        1,
    )?;
    allowlisting.publish(&allowlisting.reply(ADD, 1)?)?;

    let while_listed = allowlisting.refused(&lists_newcomer)?;
    let cut = allowlisting.publish(&allowlisting.reply(CUT, 2)?)?;
    let while_withdrawn = allowlisting.refused(&lists_newcomer)?;

    let BadaRejection::EntryLimitReached { limit } = while_listed else {
        return Err(format!("a full directory answered {while_listed:?}").into());
    };
    assert_eq!(limit.entries(), ONE_ENTRY);
    assert_eq!(cut.len(), 1);
    assert!(
        matches!(while_withdrawn, BadaRejection::EntryLimitReached { .. }),
        "{while_withdrawn:?}"
    );
    assert_eq!(allowlisting.directory.state.len(), 1);
    assert_eq!(
        allowlisting.directory.state.record_of(&trusted(&newcomer)),
        None
    );
    Ok(())
}

#[test]
fn replayed_events_and_a_restored_snapshot_are_the_same_directory() -> TestOutcome {
    let mut allowlisting = Allowlisting::begin()?;
    let listed = allowlisting.reply(ADD, 1)?;
    let cut = allowlisting.reply(CUT, 4)?;
    let events = [allowlisting.publish(&listed)?, allowlisting.publish(&cut)?].concat();
    let live = allowlisting.directory.state.clone();

    let replayed = events
        .iter()
        .fold(BadaDirectoryState::initial(), BadaDirectoryState::apply);
    let from_cbor: BadaDirectoryState = Cbor.deserialize(&Cbor.serialize(&live)?)?;
    let from_json: BadaDirectoryState = Json.deserialize(&Json.serialize(&live)?)?;
    allowlisting.directory.state = from_cbor.clone();
    let replay_after_restore = allowlisting.refused(&listed)?;

    assert_eq!(replayed, live);
    assert_eq!(from_cbor, live);
    assert_eq!(from_json, live);
    assert_eq!(
        live.records().collect::<Vec<_>>(),
        vec![&record(
            &trusted(&allowlisting.org),
            DirectoryStanding::Withdrawn,
            0,
            4,
            &cut
        )]
    );
    assert!(
        matches!(replay_after_restore, BadaRejection::StaleOrReplayed),
        "{replay_after_restore:?}"
    );
    Ok(())
}

#[test]
fn allowlist_gives_the_owner_its_own_slice_and_listed_senders_the_trusted_one() -> TestOutcome {
    let mut allowlisting = Allowlisting::begin()?;
    let (withdrawn, stranger) = (sender(80)?, sender(90)?);
    let owner = allowlisting.root.aid.clone();
    let root = &allowlisting.root;
    let replies = [
        allowlisting.reply(ADD, 1)?,
        root.replies(ADD, TRUSTED_MAILBOX_SENDER_ROLE, owner.as_identifier(), 1)?,
        root.replies(
            ADD,
            TRUSTED_MAILBOX_SENDER_ROLE,
            withdrawn.as_identifier(),
            1,
        )?,
        root.replies(
            CUT,
            TRUSTED_MAILBOX_SENDER_ROLE,
            withdrawn.as_identifier(),
            2,
        )?,
    ];
    for reply in &replies {
        allowlisting.publish(reply)?;
    }

    let senders = allowlisting.directory.state.trusted_mailbox_senders();

    assert_eq!(
        senders.class_of(&owner, &SenderAid::from(owner.clone())),
        MailboxSenderClass::OwnerController
    );
    assert_eq!(
        senders.class_of(&owner, &allowlisting.org),
        MailboxSenderClass::TrustedAllowlisted
    );
    assert_eq!(
        senders.class_of(&owner, &withdrawn),
        MailboxSenderClass::OpenExternal
    );
    assert_eq!(
        senders.class_of(&owner, &stranger),
        MailboxSenderClass::OpenExternal
    );
    assert_eq!(senders.len(), 2);
    Ok(())
}

#[test]
fn empty_allowlist_trusts_nobody_but_the_owner() -> TestOutcome {
    let allowlisting = Allowlisting::begin()?;
    let owner = allowlisting.root.aid.clone();

    let senders = allowlisting.directory.state.trusted_mailbox_senders();

    assert_eq!(senders.len(), 0);
    assert_eq!(
        senders.class_of(&owner, &allowlisting.org),
        MailboxSenderClass::OpenExternal
    );
    assert_eq!(
        senders.class_of(&owner, &SenderAid::from(owner.clone())),
        MailboxSenderClass::OwnerController
    );
    Ok(())
}

#[test]
fn directory_id_is_the_controllers_canonical_text() -> TestOutcome {
    let controller = incepted(1)?;

    let id = BadaDirectoryId::from(controller.clone());

    assert_eq!(id.to_string(), controller.to_qb64());
    assert_eq!(AsRef::<[u8]>::as_ref(&id), controller.to_qb64().as_bytes());
    assert_eq!(id.controller(), &controller);
    Ok(())
}

/// Replies about one sender, each dated a distinct second, in the order they arrive.
fn arrivals() -> impl Strategy<Value = Vec<(u8, &'static str)>> {
    subsequence((0_u8..=59).collect::<Vec<_>>(), 1..=8)
        .prop_shuffle()
        .prop_flat_map(|seconds| {
            let routes =
                proptest::collection::vec(prop_oneof![Just(ADD), Just(CUT)], seconds.len());
            (Just(seconds), routes)
        })
        .prop_map(|(seconds, routes)| seconds.into_iter().zip(routes).collect())
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 48,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn prop_directory_settles_on_the_newest_reply_in_any_arrival_order(arrivals in arrivals()) {
        let mut allowlisting = Allowlisting::begin().map_err(|fault| TestCaseError::fail(fault.to_string()))?;
        let mut newest: Option<(u8, &str)> = None;

        for (second, route) in arrivals {
            let reply = allowlisting.reply(route, second).map_err(|fault| TestCaseError::fail(fault.to_string()))?;
            let state = allowlisting.root.key_state().map_err(|fault| TestCaseError::fail(fault.to_string()))?;
            let outcome = allowlisting.directory.publish(&reply, state);
            if newest.is_none_or(|(held, _)| second > held) {
                newest = Some((second, route));
                prop_assert_eq!(outcome.map(|decided| decided.len()).map_err(|refusal| refusal.to_string()), Ok(1));
            } else {
                prop_assert!(matches!(outcome, Err(BadaRejection::StaleOrReplayed)), "{:?}", outcome);
            }
        }

        let expected: Vec<SenderAid> = newest
            .filter(|(_, route)| *route == ADD)
            .map(|_| allowlisting.org.clone())
            .into_iter()
            .collect();
        prop_assert_eq!(allowlisting.listed(), expected);
        prop_assert_eq!(
            allowlisting.directory.state.record_of(&trusted(&allowlisting.org)).map(|held| held.version.utc_nanos),
            newest.map(|(second, _)| utc_nanos_at(second))
        );
    }
}
