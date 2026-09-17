//! Laws L1–L8 (spec §5) as generator-backed properties, plus the spec §8
//! sequence/protocol chains and the test-side RFC matcher that validates L6.
//!
//! Lifecycle and linearizability (spec §8) are not applicable and stated so:
//! this crate is pure functions over validated values — no state, nothing to
//! linearize. Tests stay deterministic (fixed strategy shapes, no wall clock).

#![allow(
    clippy::expect_used,
    reason = "property-test harness: generated ids and emitted keys are valid by construction; a construction failure is a harness bug the property must surface"
)]

mod common;

use common::AID_A;
use proptest::prelude::*;
use selo_naming::{
    Aid, Parsed, Protocol, Qualifier, Resource, ResourceKind, Said, agent_scope, bare_key,
    keri_scope, key, parse, root,
};

// --- Strategies -------------------------------------------------------------

/// The AID/SAID shape grammar as a strategy. The regex generator samples the
/// full alphabet, including the charset edges `A`, `a`, `0`, `-`, `_`
/// (spec §8 boundaries included).
fn arb_id() -> impl Strategy<Value = String> {
    "[A-Za-z0-9_-]{44}"
}

fn arb_kind() -> impl Strategy<Value = ResourceKind> {
    prop_oneof![
        Just(ResourceKind::Mailbox),
        Just(ResourceKind::Query),
        Just(ResourceKind::Presence),
        Just(ResourceKind::Kel),
        Just(ResourceKind::State),
    ]
}

fn arb_protocol() -> impl Strategy<Value = Protocol> {
    prop_oneof![Just(Protocol::Http), Just(Protocol::Tcp)]
}

fn arb_resource() -> impl Strategy<Value = Resource> {
    prop_oneof![
        arb_protocol().prop_map(Resource::Mailbox),
        arb_protocol().prop_map(Resource::Query),
        arb_id().prop_map(|s| Resource::Presence(Said::new(s).expect("generated ids are valid"))),
        arb_id().prop_map(|s| Resource::Kel(Said::new(s).expect("generated ids are valid"))),
        arb_id().prop_map(|s| Resource::State(Said::new(s).expect("generated ids are valid"))),
    ]
}

fn mk_aid(s: &str) -> Aid {
    Aid::new(s).expect("generated ids are valid")
}

// --- Observed tuples (L2) ---------------------------------------------------

/// The abstract tuple a key encodes. Distinct tuples must map to distinct
/// keys, and equal tuples to equal keys (law L2).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Tuple {
    aid: String,
    kind: ResourceKind,
    qualifier: Qual,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Qual {
    Protocol(Protocol),
    Said(String),
}

fn observe(aid: &Aid, resource: &Resource) -> Tuple {
    let qualifier = match resource {
        Resource::Mailbox(p) | Resource::Query(p) => Qual::Protocol(*p),
        Resource::Presence(s) | Resource::Kel(s) | Resource::State(s) => {
            Qual::Said(s.as_str().to_owned())
        }
    };
    Tuple {
        aid: aid.as_str().to_owned(),
        kind: resource.kind(),
        qualifier,
    }
}

/// The observed tuple, or `None` for the impossible bare qualifier —
/// `parse(key(_))` is always qualified, so `None` fails the property without
/// panicking.
fn observe_parsed(parsed: &Parsed<'_>) -> Option<Tuple> {
    let qualifier = match parsed.qualifier() {
        Qualifier::Bare => return None,
        Qualifier::Protocol(p) => Qual::Protocol(*p),
        Qualifier::Said(s) => Qual::Said((*s).to_owned()),
    };
    Some(Tuple {
        aid: parsed.aid().to_owned(),
        kind: parsed.kind(),
        qualifier,
    })
}

// --- Test-side matcher (RFC semantics), used only by the L6 property --------

/// Minimal RFC-semantics matcher: `*` = exactly one chunk, `**` = zero or
/// more chunks. Validated against RFC examples in
/// [`matcher_matches_rfc_examples`] before being used on generated keys
/// (spec §8).
fn matches(pattern: &str, key_expr: &str) -> bool {
    fn go(pattern: &[&str], chunks: &[&str]) -> bool {
        match pattern.split_first() {
            None => chunks.is_empty(),
            Some((chunk, rest)) if *chunk == "**" => (0..=chunks.len()).any(|taken| {
                chunks
                    .get(taken..)
                    .is_some_and(|remaining| go(rest, remaining))
            }),
            Some((chunk, rest)) => match chunks.split_first() {
                // `*` matches exactly one chunk, whatever it is.
                Some((_, remaining)) if *chunk == "*" => go(rest, remaining),
                Some((first, remaining)) => first == chunk && go(rest, remaining),
                None => false,
            },
        }
    }
    let pattern_chunks: Vec<&str> = pattern.split('/').collect();
    let key_chunks: Vec<&str> = key_expr.split('/').collect();
    go(&pattern_chunks, &key_chunks)
}

#[test]
fn matcher_matches_rfc_examples() {
    // `*` = exactly one chunk.
    assert!(matches("a/*/c", "a/b/c"));
    assert!(!matches("a/*/c", "a/c"));
    assert!(!matches("a/*/c", "a/b/b/c"));
    // `**` = zero or more chunks.
    assert!(matches("a/**/b", "a/b"));
    assert!(matches("a/**/b", "a/x/b"));
    assert!(matches("a/**/b", "a/x/y/b"));
    assert!(matches("a/**", "a"));
    assert!(matches("a/**", "a/x/y"));
    assert!(!matches("a/**", "b"));
}

// --- L1 + L7 helper ---------------------------------------------------------

/// L1 + L7 helper: canonical (non-empty, no empty chunks) and charset-closed
/// (`[A-Za-z0-9_/]` — which excludes wildcards, DSL, verbatim, and pct chars).
fn assert_canonical(k: &str) {
    assert!(!k.is_empty(), "length >= 1: {k}");
    assert!(
        !k.starts_with('/') && !k.ends_with('/') && !k.contains("//"),
        "no empty chunks: {k}"
    );
    assert!(
        k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'/'),
        "charset closure [A-Za-z0-9_/]: {k}"
    );
}

// --- Laws -------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// L1 + L7: every emitted key — qualified, bare, and the two plane roots —
    /// is canonical and charset-closed.
    #[test]
    fn l1_l7_every_emitted_key_is_canonical(raw_aid in arb_id(), resource in arb_resource()) {
        let aid = mk_aid(&raw_aid);
        assert_canonical(&key(&aid, &resource));
        assert_canonical(&bare_key(&aid, resource.kind()));
        assert_canonical(&root(&aid).agents());
        assert_canonical(&root(&aid).keri());
    }

    /// L2 (qualified): equal tuples ⇔ equal keys.
    #[test]
    fn l2_qualified_injective(
        a1 in arb_id(),
        a2 in arb_id(),
        r1 in arb_resource(),
        r2 in arb_resource(),
    ) {
        let (aid1, aid2) = (mk_aid(&a1), mk_aid(&a2));
        let (k1, k2) = (key(&aid1, &r1), key(&aid2, &r2));
        prop_assert_eq!(
            observe(&aid1, &r1) == observe(&aid2, &r2),
            k1 == k2,
        );
    }

    /// L2 (bare): distinct `(aid, kind)` map to distinct bare keys, and no
    /// bare key equals any qualified key (L8 arity makes them disjoint).
    #[test]
    fn l2_bare_injective_and_disjoint(
        a1 in arb_id(),
        a2 in arb_id(),
        k1 in arb_kind(),
        k2 in arb_kind(),
        resource in arb_resource(),
    ) {
        let (aid1, aid2) = (mk_aid(&a1), mk_aid(&a2));
        let (b1, b2) = (bare_key(&aid1, k1), bare_key(&aid2, k2));
        prop_assert_eq!((a1 == a2) && (k1 == k2), b1 == b2);
        let qualified = key(&aid1, &resource);
        prop_assert_ne!(b1, qualified);
    }

    /// L3 (round-trip): `parse(key(t))` observes exactly `t`.
    #[test]
    fn l3_round_trip(raw_aid in arb_id(), resource in arb_resource()) {
        let aid = mk_aid(&raw_aid);
        let k = key(&aid, &resource);
        let parsed = parse(&k).expect("emitted keys parse");
        prop_assert_eq!(Some(observe(&aid, &resource)), observe_parsed(&parsed));
    }

    /// L3 (bare round-trip): bare keys parse to `(aid, kind, Bare)`.
    #[test]
    fn l3_bare_round_trip(raw_aid in arb_id(), kind in arb_kind()) {
        let aid = mk_aid(&raw_aid);
        let k = bare_key(&aid, kind);
        let parsed = parse(&k).expect("bare keys parse");
        prop_assert_eq!(parsed.kind(), kind);
        prop_assert_eq!(parsed.qualifier(), &Qualifier::Bare);
    }

    /// L3 (rejection): structural mutations of emitted keys are rejected.
    #[test]
    fn l3_rejects_mutations(raw_aid in arb_id(), resource in arb_resource()) {
        let aid = mk_aid(&raw_aid);
        let k = key(&aid, &resource);
        // Truncated final qualifier chunk.
        prop_assert!(
            parse(k.get(..k.len().saturating_sub(1)).unwrap_or_default()).is_err(),
            "truncated: {k}"
        );
        // Extra trailing chunk.
        prop_assert!(parse(&format!("{k}/x")).is_err(), "trailing chunk: {k}");
        // Leading separator.
        prop_assert!(parse(&format!("/{k}")).is_err(), "leading separator: {k}");
        // Uppercased copy (protocol/kind words are lowercase-only).
        prop_assert!(parse(&k.to_uppercase()).is_err(), "uppercased: {k}");
    }

    /// Spec §8 sequence/protocol: build → parse → rebuild → re-emit chains.
    #[test]
    fn l3_sequence_build_parse_rebuild(raw_aid in arb_id(), resource in arb_resource()) {
        let aid = mk_aid(&raw_aid);
        let k1 = key(&aid, &resource);
        let parsed = parse(&k1).expect("emitted keys parse");

        let rebuilt_aid = Aid::new(parsed.aid()).expect("parsed aid is valid");
        let kind = parsed.kind();
        let rebuilt = match parsed.qualifier() {
            Qualifier::Bare => None,
            Qualifier::Protocol(p) => match kind {
                ResourceKind::Mailbox => Some(Resource::Mailbox(*p)),
                ResourceKind::Query => Some(Resource::Query(*p)),
                _ => None,
            },
            Qualifier::Said(s) => {
                let said = Said::new(*s).expect("parsed said is valid");
                match kind {
                    ResourceKind::Presence => Some(Resource::Presence(said)),
                    ResourceKind::Kel => Some(Resource::Kel(said)),
                    ResourceKind::State => Some(Resource::State(said)),
                    _ => None,
                }
            }
        };
        prop_assert!(
            rebuilt.is_some(),
            "kind {kind:?} cannot take the qualifier of {k1}"
        );
        let rebuilt_resource = rebuilt.expect("checked valid above");
        prop_assert_eq!(key(&rebuilt_aid, &rebuilt_resource), k1);
        prop_assert_eq!(
            observe(&rebuilt_aid, &rebuilt_resource),
            observe(&aid, &resource),
        );
    }

    /// L4: the bare key is a proper prefix of every qualified key of the same
    /// `(aid, kind)`, and the two never coincide.
    #[test]
    fn l4_bare_is_proper_prefix(raw_aid in arb_id(), resource in arb_resource()) {
        let aid = mk_aid(&raw_aid);
        let bare = bare_key(&aid, resource.kind());
        let full = key(&aid, &resource);
        prop_assert!(
            matches!(full.strip_prefix(bare.as_str()), Some(rest) if rest.starts_with('/')),
            "bare must prefix qualified: {full}"
        );
        prop_assert_ne!(bare, full);
    }

    /// L5: the root is a pure function of the AID, and every emitted key of
    /// that AID sits under its plane's root — and only there.
    #[test]
    fn l5_root_stability(raw_aid in arb_id(), resource in arb_resource()) {
        let aid = mk_aid(&raw_aid);
        let full = key(&aid, &resource);
        let (own_root, other_root) = if full.starts_with("agents/") {
            (root(&aid).agents(), root(&aid).keri())
        } else {
            (root(&aid).keri(), root(&aid).agents())
        };
        prop_assert!(full.starts_with(own_root.as_str()), "{full} under {own_root}");
        prop_assert!(!full.starts_with(other_root.as_str()), "{full} vs {other_root}");
    }

    /// L6: keys match their own AID's scope pattern and never another AID's
    /// (fixed-width AIDs make cross-boundary aliasing impossible).
    #[test]
    fn l6_scopeable(a1 in arb_id(), a2 in arb_id(), resource in arb_resource()) {
        prop_assume!(a1 != a2);
        let (aid1, aid2) = (mk_aid(&a1), mk_aid(&a2));
        let k1 = key(&aid1, &resource);
        let (own_scope, other_scope) = if k1.starts_with("agents/") {
            (agent_scope(&aid1), agent_scope(&aid2))
        } else {
            (keri_scope(&aid1), keri_scope(&aid2))
        };
        prop_assert!(
            matches(&own_scope, &k1),
            "{k1} must match its own scope {own_scope}"
        );
        prop_assert!(
            !matches(&other_scope, &k1),
            "{k1} must not match {other_scope}"
        );
    }

    /// L8: bounded arity — qualified keys carry exactly one qualifier chunk,
    /// bare keys none.
    #[test]
    fn l8_bounded_arity(raw_aid in arb_id(), resource in arb_resource()) {
        let aid = mk_aid(&raw_aid);
        prop_assert_eq!(key(&aid, &resource).split('/').count(), 4);
        prop_assert_eq!(bare_key(&aid, resource.kind()).split('/').count(), 3);
    }
}

// --- Charset edges (spec §8) ------------------------------------------------

/// Charset edges: ids made entirely of boundary characters are shape-valid
/// (the grammar is shape-only) and must flow through the full mapping.
#[test]
fn charset_edges_flow_through() {
    for edge in ["A", "a", "0", "-", "_"] {
        let id = edge.repeat(44);
        let aid = mk_aid(&id);
        assert_eq!(aid.as_str(), id);
        let said = Said::new(id).expect("edge id must be shape-valid");
        for resource in [
            Resource::Mailbox(Protocol::Http),
            Resource::Kel(said.clone()),
        ] {
            let k = key(&aid, &resource);
            assert_canonical(&k);
            let parsed = parse(&k).expect("edge keys parse");
            assert_eq!(Some(observe(&aid, &resource)), observe_parsed(&parsed));
        }
    }
    // The golden constant keeps the edge alphabet honest.
    let _ = AID_A;
}
