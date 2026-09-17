//! Golden vectors from the naming spec (§7): byte-exact emission, parse
//! round-trips, and the deliberate SAID_1-under-two-kinds injectivity case.
//! The sequence/protocol chains (spec §8) run over every vector.

#![expect(
    clippy::expect_used,
    reason = "golden fixture keys are valid by construction; a construction failure is a fixture bug the test must surface"
)]

mod common;

use common::{AID_A, AID_B, SAID_1, SAID_2, aid_a, aid_b, said_1, said_2};
use selo_naming::{Aid, Protocol, Qualifier, Resource, ResourceKind, bare_key, key, parse, root};

#[test]
fn vector_1_mailbox_http() {
    assert_eq!(
        key(&aid_a(), &Resource::Mailbox(Protocol::Http)),
        "agents/E1Zbf2fXbJHaHdMHQdcLNSCa7mXjTGOXjQ2LNpGH6Z2Q/mailbox/http"
    );
}

#[test]
fn vector_2_query_tcp() {
    assert_eq!(
        key(&aid_a(), &Resource::Query(Protocol::Tcp)),
        "agents/E1Zbf2fXbJHaHdMHQdcLNSCa7mXjTGOXjQ2LNpGH6Z2Q/query/tcp"
    );
}

#[test]
fn vector_3_presence_said2() {
    assert_eq!(
        key(&aid_b(), &Resource::Presence(said_2())),
        "agents/Bf2IqWnbG0OXTLVdoBdAYgj5XHLmUEUPiSFTtcH5VvNM/presence/EKjc9o7sVlngamJz3ZJDICPJZC8jFSxqPXJQxv9RbQaY"
    );
}

#[test]
fn vector_4_kel_said1() {
    assert_eq!(
        key(&aid_a(), &Resource::Kel(said_1())),
        "keri/E1Zbf2fXbJHaHdMHQdcLNSCa7mXjTGOXjQ2LNpGH6Z2Q/kel/EmR0Pjb9xBn05MqYNavy3xcPjSDKn7ZrqZ2fBcFjqYz2"
    );
}

#[test]
fn vector_5_state_said1() {
    assert_eq!(
        key(&aid_a(), &Resource::State(said_1())),
        "keri/E1Zbf2fXbJHaHdMHQdcLNSCa7mXjTGOXjQ2LNpGH6Z2Q/state/EmR0Pjb9xBn05MqYNavy3xcPjSDKn7ZrqZ2fBcFjqYz2"
    );
}

#[test]
fn vector_6_bare_mailbox_root() {
    assert_eq!(
        bare_key(&aid_a(), ResourceKind::Mailbox),
        "agents/E1Zbf2fXbJHaHdMHQdcLNSCa7mXjTGOXjQ2LNpGH6Z2Q/mailbox"
    );
}

/// L2 across kinds: vectors 4 and 5 reuse `SAID_1` under two kinds and must
/// stay distinct.
#[test]
fn vectors_4_and_5_stay_distinct() {
    let kel = key(&aid_a(), &Resource::Kel(said_1()));
    let state = key(&aid_a(), &Resource::State(said_1()));
    assert_ne!(kel, state);
}

/// Sequence/protocol chain: every golden key parses back to exactly the tuple
/// that produced it (L3), including plane, kind, and qualifier.
#[test]
fn every_golden_key_round_trips() {
    let cases: Vec<(Aid, Resource)> = vec![
        (aid_a(), Resource::Mailbox(Protocol::Http)),
        (aid_a(), Resource::Query(Protocol::Tcp)),
        (aid_b(), Resource::Presence(said_2())),
        (aid_a(), Resource::Kel(said_1())),
        (aid_a(), Resource::State(said_1())),
    ];
    for (aid, resource) in &cases {
        let k = key(aid, resource);
        let parsed = parse(&k).expect("golden keys parse");
        assert_eq!(parsed.aid(), aid.as_str());
        assert_eq!(parsed.kind(), resource.kind());
        // The qualifier slot is fixed per kind (spec §3), so the expected
        // qualifier is derivable from the emitted resource itself.
        let expected_qualifier: Qualifier<'_> = match resource {
            Resource::Mailbox(p) | Resource::Query(p) => Qualifier::Protocol(*p),
            Resource::Presence(s) | Resource::Kel(s) | Resource::State(s) => {
                Qualifier::Said(s.as_str())
            }
        };
        assert_eq!(parsed.qualifier(), &expected_qualifier, "{k}");
    }
}

/// L5: plane roots are a pure function of the AID, byte-exact.
#[test]
fn roots_are_byte_exact_and_aid_pure() {
    let r = root(&aid_a());
    assert_eq!(
        r.agents(),
        "agents/E1Zbf2fXbJHaHdMHQdcLNSCa7mXjTGOXjQ2LNpGH6Z2Q"
    );
    assert_eq!(
        r.keri(),
        "keri/E1Zbf2fXbJHaHdMHQdcLNSCa7mXjTGOXjQ2LNpGH6Z2Q"
    );
    assert_eq!(
        root(&aid_b()).agents(),
        "agents/Bf2IqWnbG0OXTLVdoBdAYgj5XHLmUEUPiSFTtcH5VvNM"
    );
    assert_eq!(r.aid().as_str(), AID_A);
}

/// L6 (golden check): agent-plane keys sit under `agents/<aid>/`, keri-plane
/// keys under `keri/<aid>/` — and never under the other plane's root.
#[test]
fn golden_keys_sit_under_their_plane_roots() {
    let agents_root = root(&aid_a()).agents();
    let keri_root = root(&aid_a()).keri();
    let mailbox = key(&aid_a(), &Resource::Mailbox(Protocol::Http));
    let kel = key(&aid_a(), &Resource::Kel(said_1()));
    assert!(mailbox.starts_with(&agents_root), "{mailbox}");
    assert!(kel.starts_with(&keri_root), "{kel}");
    assert!(!mailbox.starts_with(&keri_root));
    assert!(!kel.starts_with(&agents_root));
}

/// Vector constants agree with the spec text itself: 44 base64url characters
/// each (a malformed constant would poison every test in this suite).
#[test]
fn golden_constants_are_shape_valid() {
    for constant in [AID_A, AID_B, SAID_1, SAID_2] {
        assert_eq!(constant.len(), 44, "{constant}");
        assert!(
            constant
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
            "{constant}"
        );
    }
}
