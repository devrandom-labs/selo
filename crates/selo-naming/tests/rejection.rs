//! Defensive boundary (spec §8): the collision/rejection matrix. Bug-probe
//! style — every test here fails if its guard is missing.

#![expect(
    clippy::expect_used,
    reason = "rejection fixtures parse golden inputs; a construction failure is a fixture bug the test must surface"
)]

mod common;

use common::{AID_A, SAID_1};
use selo_naming::{Aid, NamingError, Protocol, Qualifier, ResourceKind, Said, parse};

/// Characters that must never survive any field: chunk separators, Zenoh
/// wildcards, DSL/verbatim/pct syntax, spacing, non-ASCII. (`/` probes the
/// empty-chunk guard; the rest probe the charset grammar.)
const INJECTIONS: &[char] = &['/', '*', '$', '#', '?', '@', '.', '~', '%', ' ', 'é'];

/// Replaces the first character of a shape-valid id with `c` (width may grow
/// for multi-byte `c` — the grammar must reject that too). Tests may slice at
/// byte 1: golden ids are ASCII.
fn injected(base: &str, c: char) -> String {
    let mut out = String::with_capacity(base.len().saturating_add(4));
    out.push(c);
    if let Some(rest) = base.get(1..) {
        out.push_str(rest);
    }
    out
}

#[test]
fn constructor_rejects_every_injection() {
    for c in INJECTIONS {
        let s = injected(AID_A, *c);
        assert!(
            matches!(Aid::new(s.clone()), Err(NamingError::InvalidAid(_))),
            "Aid must reject {c:?} injection"
        );
        assert!(
            matches!(Said::new(s), Err(NamingError::InvalidSaid(_))),
            "Said must reject {c:?} injection"
        );
    }
}

#[test]
fn constructor_rejects_length_boundaries() {
    for bad in [
        String::new(),
        "a".to_owned(),
        "a".repeat(43),
        "a".repeat(45),
        "a".repeat(87),
    ] {
        let n = bad.len();
        assert!(
            matches!(Aid::new(bad.clone()), Err(NamingError::InvalidAid(_))),
            "Aid must reject length {n}"
        );
        assert!(
            matches!(Said::new(bad), Err(NamingError::InvalidSaid(_))),
            "Said must reject length {n}"
        );
    }
    // The law holds at the boundary itself: exactly 44 is accepted.
    assert_eq!(
        Aid::new(AID_A).expect("golden AID must construct").as_str(),
        AID_A
    );
    assert_eq!(
        Said::new(SAID_1)
            .expect("golden SAID must construct")
            .as_str(),
        SAID_1
    );
}

#[test]
fn protocol_word_rejects_unknown_and_case_variants() {
    for bad in ["HTTP", "Http", "hTtP", "ws", "", "http ", " http"] {
        assert!(
            matches!(
                bad.parse::<Protocol>(),
                Err(NamingError::InvalidProtocol(_))
            ),
            "protocol must reject {bad:?}"
        );
    }
    assert_eq!("http".parse::<Protocol>(), Ok(Protocol::Http));
    assert_eq!("tcp".parse::<Protocol>(), Ok(Protocol::Tcp));
}

#[test]
fn kind_word_rejects_unknown_and_case_variants() {
    for bad in ["mailboxes", "KEL", "Kel", "kel ", " kel", ""] {
        assert!(
            matches!(
                bad.parse::<ResourceKind>(),
                Err(NamingError::InvalidKind(_))
            ),
            "kind must reject {bad:?}"
        );
    }
    for (good, kind) in [
        ("mailbox", ResourceKind::Mailbox),
        ("query", ResourceKind::Query),
        ("presence", ResourceKind::Presence),
        ("kel", ResourceKind::Kel),
        ("state", ResourceKind::State),
    ] {
        assert_eq!(good.parse::<ResourceKind>(), Ok(kind), "{good:?}");
    }
}

/// Every foreign input is rejected — the full spec §8 list plus arity,
/// cross-plane, and pct-encoding probes.
#[test]
fn parse_rejects_every_foreign_input() {
    let aid = AID_A;
    let bad_keys: Vec<String> = vec![
        "agents//mailbox/http".to_owned(),
        format!("agents/{aid}/mailbox/"),
        format!("/agents/{aid}/mailbox/http"),
        format!("agents/{aid}/mailbox/http/extra"),
        format!("agents/{aid}/*/http"),
        format!("agents/{aid}/mailbox/$*"),
        format!("@agents/{aid}/mailbox"),
        format!("agents/{aid}/kel/{SAID_1}"), // kel is a keri-plane kind
        format!("keri/{aid}/mailbox/http"),   // mailbox is an agents-plane kind
        format!("agents/{aid}/mailbox/HTTP"), // uppercase protocol word
        format!("agents/{aid}/mailboxes/http"), // unknown kind word
        format!("agents/{aid}"),              // plane root: a scope, not a key
        format!("agents/{aid}/**"),           // wildcard scope pattern, not a key
        format!("keri/{aid}/kel/{SAID_1}/more/chunks"), // too many chunks
        format!("agents/{aid}/presence/{SAID_1}0"), // 45-char SAID
        format!("agents/{aid}%2F/mailbox/http"), // pct-encoding in the AID chunk
        String::new(),
    ];
    for bad in bad_keys {
        assert!(parse(&bad).is_err(), "parse must reject {bad:?}");
    }
}

/// Injections into the parse-side kind and qualifier slots must also fail.
#[test]
fn parse_rejects_every_injection() {
    for c in INJECTIONS {
        let in_kind = format!("agents/{AID_A}/{c}mailbox/http");
        assert!(
            parse(&in_kind).is_err(),
            "kind slot must reject {c:?} injection"
        );
        let in_qualifier = format!("agents/{AID_A}/mailbox/{c}http");
        assert!(
            parse(&in_qualifier).is_err(),
            "qualifier slot must reject {c:?} injection"
        );
    }
}

/// Failure domains are precise, not generic rejections.
#[test]
fn parse_rejects_with_precise_failure_domains() {
    let aid = AID_A;
    assert!(matches!(
        parse("agents/short/mailbox/http"),
        Err(NamingError::InvalidAid(_))
    ));
    assert!(matches!(
        parse(&format!("agents/{aid}/mailbox/HTTP")),
        Err(NamingError::InvalidProtocol(_))
    ));
    assert!(matches!(
        parse(&format!("agents/{aid}/mailbox/ws")),
        Err(NamingError::InvalidProtocol(_))
    ));
    assert!(matches!(
        parse(&format!("agents/{aid}/mailboxes/http")),
        Err(NamingError::InvalidKind(_))
    ));
    assert!(matches!(
        parse(&format!("agents/{aid}/presence/not-a-said")),
        Err(NamingError::InvalidSaid(_))
    ));
    assert!(matches!(
        parse(&format!("@agents/{aid}/mailbox")),
        Err(NamingError::NonCanonical(_))
    ));
    assert!(matches!(
        parse(&format!("agents/{aid}/kel/{SAID_1}")),
        Err(NamingError::NonCanonical(_))
    ));
    assert!(matches!(
        parse(&format!("keri/{aid}/mailbox/http")),
        Err(NamingError::NonCanonical(_))
    ));
    assert!(matches!(
        parse(&format!("agents/{aid}/mailbox/http/extra")),
        Err(NamingError::NonCanonical(_))
    ));
    assert!(matches!(
        parse(&format!("agents/{aid}/mailbox/")),
        Err(NamingError::NonCanonical(_))
    ));
    assert!(matches!(
        parse(&format!("/agents/{aid}/mailbox/http")),
        Err(NamingError::NonCanonical(_))
    ));
    assert!(matches!(
        parse("agents//mailbox/http"),
        Err(NamingError::NonCanonical(_))
    ));
    assert!(matches!(
        parse(&format!("agents/{aid}")),
        Err(NamingError::NonCanonical(_))
    ));
    assert!(matches!(
        parse(&format!("agents/{aid}/**")),
        Err(NamingError::NonCanonical(_))
    ));
    assert!(matches!(parse(""), Err(NamingError::NonCanonical(_))));
}

/// `keri/<aid>/kel/<said>` parses as `kel` — the spec §8 claim that the same
/// string can never parse as `state` (kinds are part of the parsed tuple).
#[test]
fn kel_key_never_parses_as_state() {
    let k = format!("keri/{AID_A}/kel/{SAID_1}");
    let parsed = parse(&k).expect("well-formed kel key");
    assert_eq!(parsed.kind(), ResourceKind::Kel);
    assert!(matches!(
        parsed.qualifier(),
        Qualifier::Said(s) if *s == SAID_1
    ));
}

/// Bare collection roots parse with a [`Qualifier::Bare`] qualifier (spec §3).
#[test]
fn bare_roots_parse() {
    let bare_agents = format!("agents/{AID_A}/mailbox");
    let parsed_agents = parse(&bare_agents).expect("bare agents root");
    assert_eq!(parsed_agents.kind(), ResourceKind::Mailbox);
    assert_eq!(parsed_agents.qualifier(), &Qualifier::Bare);

    let bare_keri = format!("keri/{AID_A}/kel");
    let parsed_keri = parse(&bare_keri).expect("bare keri root");
    assert_eq!(parsed_keri.kind(), ResourceKind::Kel);
    assert_eq!(parsed_keri.qualifier(), &Qualifier::Bare);
}
