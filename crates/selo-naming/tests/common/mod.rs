//! Shared fixtures: the golden vector constants from the naming spec (§7).
//! Shape vectors — syntactically valid base64url, no cryptographic meaning.
//!
//! Compiled once per test binary, so not every item is used by every binary;
//! the dead-code allowance is scoped to this fixture module.

#![allow(
    dead_code,
    reason = "fixture helpers are not all referenced by every test binary"
)]
#![expect(
    clippy::expect_used,
    reason = "golden fixture ids are compile-time constants; construction failure is a fixture bug, not a caller-visible path"
)]

use selo_naming::{Aid, Said};

pub const AID_A: &str = "E1Zbf2fXbJHaHdMHQdcLNSCa7mXjTGOXjQ2LNpGH6Z2Q";
pub const AID_B: &str = "Bf2IqWnbG0OXTLVdoBdAYgj5XHLmUEUPiSFTtcH5VvNM";
pub const SAID_1: &str = "EmR0Pjb9xBn05MqYNavy3xcPjSDKn7ZrqZ2fBcFjqYz2";
pub const SAID_2: &str = "EKjc9o7sVlngamJz3ZJDICPJZC8jFSxqPXJQxv9RbQaY";

#[must_use]
pub fn aid_a() -> Aid {
    Aid::new(AID_A).expect("golden AID_A is shape-valid")
}

#[must_use]
pub fn aid_b() -> Aid {
    Aid::new(AID_B).expect("golden AID_B is shape-valid")
}

#[must_use]
pub fn said_1() -> Said {
    Said::new(SAID_1).expect("golden SAID_1 is shape-valid")
}

#[must_use]
pub fn said_2() -> Said {
    Said::new(SAID_2).expect("golden SAID_2 is shape-valid")
}
