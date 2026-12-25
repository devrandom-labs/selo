#!/usr/bin/env bash
# Self-test with defect-inversion probes for Selo's mechanical anti-bloat & crate-offload
# gates in `architecture/step.sh` and `architecture/design/fitness.sh`:
#   1. `error[reuse-note]` on new production `.rs` module without `Reuse:` (crates/ and tools/)
#   2. `error[weak-reuse-note]` on placeholders (`none`, `` `nothing` ``, `std::vec`)
#   3. `step: ok` when concrete `Reuse: moka bounded TTL cache` or `Reuse: cesr-rs` is supplied
#   4. Inline `#[cfg(test)]` additions count toward test threshold (>200), not production (>80)
#   5. `error[test-reuse-note]` on `> 200` added test lines without `Reuse:`
#   6. `error[test-heavy-harness]` on real `TcpListener::bind`, `UnixListener::bind`, and inline
#      `#[cfg(test)]` `TcpListener::bind` without `TestLayer:`
#   7. Comments (`// TcpListener::bind(...)`, `// unreachable!()`) and `git mv` test renames
#      do NOT trigger false positives (`step: ok`), while real `unreachable!()` fails
#   8. Unbypassable `error[actor-purity-ratchet]` on `hand-rolled-jwk-json` (even WITH `Design:`)
#   9. `hand-rolled-dot-token-split` fails without `Design:`, passes WITH `Design:`
#  10. `ticket-map-worker` & `hand-rolled-endian-codec` fail without `Design:`
set -euo pipefail
export LC_ALL=C GIT_PAGER=cat

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
ARCH_ROOT="$(cd -- "$HERE/.." && pwd -P)"

TMP="$(mktemp -d)"
trap 'chmod -R u+w "$TMP" 2>/dev/null || true; rm -rf -- "$TMP"' EXIT

REPO="$TMP/repo"
mkdir -p "$REPO/crates/verify/src" "$REPO/crates/verify/tests" "$REPO/tools/helper/src" "$REPO/fuzz" "$REPO/.cargo"
cp -R "$ARCH_ROOT" "$REPO/architecture"
chmod -R u+w "$REPO"

cat <<'EOF' > "$REPO/Cargo.toml"
[workspace]
resolver = "3"
members = ["crates/verify", "tools/helper"]

[workspace.lints.clippy]
cognitive_complexity = "forbid"
EOF

cat <<'EOF' > "$REPO/clippy.toml"
cognitive-complexity-threshold = 15
EOF

cat <<'EOF' > "$REPO/Cargo.lock"
version = 4

[[package]]
name = "cesr-rs"
version = "0.14.0"

[[package]]
name = "moka"
version = "0.12.10"

[[package]]
name = "selo-verify"
version = "0.1.0"

[[package]]
name = "selo-helper"
version = "0.1.0"
EOF

cat <<'EOF' > "$REPO/.cargo/mutants-baseline.json"
{
  "equivalent_mutants": []
}
EOF

cat <<'EOF' > "$REPO/crates/verify/Cargo.toml"
[package]
name = "selo-verify"
version = "0.1.0"
edition = "2024"

[lints]
workspace = true
EOF

cat <<'EOF' > "$REPO/tools/helper/Cargo.toml"
[package]
name = "selo-helper"
version = "0.1.0"
edition = "2024"

[lints]
workspace = true
EOF

cat <<'EOF' > "$REPO/tools/helper/src/lib.rs"
//! Minimal tool fixture.

/// Constant marker.
#[must_use]
pub const fn marker() -> u32 {
    7
}
EOF

cat <<'EOF' > "$REPO/crates/verify/src/lib.rs"
//! Minimal fixture crate for step.sh anti-bloat self-tests.
#![no_std]

/// Add one properly without hand-rolled bloat.
#[must_use]
pub const fn next_seq(v: u64) -> Option<u64> {
    v.checked_add(1)
}
EOF

cat <<'EOF' > "$REPO/crates/verify/tests/basic.rs"
#[test]
fn checks_next_seq() {
    assert_eq!(selo_verify::next_seq(1), Some(2));
}
EOF

cat <<'EOF' > "$REPO/crates/verify/tests/existing_live.rs"
use std::net::TcpListener;

#[test]
fn pre_existing_listener_fixture() {
    let listener = TcpListener::bind("127.0.0.1:0");
    assert!(listener.is_ok());
}
EOF

cd "$REPO"
git init -q -b main
git config user.name "Selftest"
git config user.email "selftest@devrandom.co"
git add .
git commit -q -m "chore: base fixture"
BASE_SHA="$(git rev-parse HEAD)"

FAILS=0
PASSES=0

expect_fail() {
  local label="$1" pattern="$2" out="" status=0
  shift 2
  out="$("$@" 2>&1)" || status=$?
  if (( status == 0 )); then
    echo "ANTIBLOAT SELFTEST FAIL [$label]: expected non-zero exit, got 0" >&2
    echo "$out" >&2
    exit 1
  fi
  if ! grep -Fq -- "$pattern" <<< "$out"; then
    echo "ANTIBLOAT SELFTEST FAIL [$label]: missing expected diagnostic '$pattern'" >&2
    echo "$out" >&2
    exit 1
  fi
  if grep -Fq -- "command not found" <<< "$out"; then
    echo "ANTIBLOAT SELFTEST FAIL [$label]: shell diagnostic leaked 'command not found'" >&2
    echo "$out" >&2
    exit 1
  fi
  FAILS=$((FAILS + 1))
}

expect_pass() {
  local label="$1" out="" status=0
  shift
  out="$("$@" 2>&1)" || status=$?
  if (( status != 0 )); then
    echo "ANTIBLOAT SELFTEST FAIL [$label]: expected exit 0, got $status" >&2
    echo "$out" >&2
    exit 1
  fi
  PASSES=$((PASSES + 1))
}

reset_branch() {
  git checkout -q -B work "$BASE_SHA"
  git clean -fdq
}

# 1. New production `.rs` module in `crates/` and `tools/` without `Reuse:` -> `error[reuse-note]`.
reset_branch
cat <<'EOF' > crates/verify/src/extra.rs
//! Extra module.
#[must_use]
pub const fn id(v: u64) -> u64 {
    v
}
EOF
printf '\npub mod extra;\n' >> crates/verify/src/lib.rs
git add .
git commit -q -m "feat(verify): add extra module without reuse trailer"
expect_fail "new crate module without Reuse trailer" "error[reuse-note]" \
  env STEP_BASE="$BASE_SHA" bash architecture/step.sh

# 2. Placeholder `Reuse: none`, ``Reuse: `nothing` ``, ``Reuse: `mine` ``, `Reuse: my::own_helper`, `Reuse: wrote it in foo.rs`, and `Reuse: std::vec` -> `error[weak-reuse-note]`.
git commit -q --amend -m "feat(verify): add extra module" -m "Reuse: none"
expect_fail "weak Reuse: none trailer" "error[weak-reuse-note]" \
  env STEP_BASE="$BASE_SHA" bash architecture/step.sh

git commit -q --amend -m "feat(verify): add extra module" -m 'Reuse: `nothing`'
expect_fail "weak Reuse: backticked nothing trailer" "error[weak-reuse-note]" \
  env STEP_BASE="$BASE_SHA" bash architecture/step.sh

git commit -q --amend -m "feat(verify): add extra module" -m 'Reuse: `mine`'
expect_fail "weak Reuse: backticked unknown word trailer" "error[weak-reuse-note]" \
  env STEP_BASE="$BASE_SHA" bash architecture/step.sh

git commit -q --amend -m "feat(verify): add extra module" -m "Reuse: my::own_helper"
expect_fail "weak Reuse: unknown crate root symbol trailer" "error[weak-reuse-note]" \
  env STEP_BASE="$BASE_SHA" bash architecture/step.sh

git commit -q --amend -m "feat(verify): add extra module" -m "Reuse: wrote it in foo.rs"
expect_fail "weak Reuse: untracked foo.rs trailer" "error[weak-reuse-note]" \
  env STEP_BASE="$BASE_SHA" bash architecture/step.sh

git commit -q --amend -m "feat(verify): add extra module" -m "Reuse: crates/verify/src/extra.rs"
expect_fail "weak Reuse: self-citing new module path" "error[weak-reuse-note]" \
  env STEP_BASE="$BASE_SHA" bash architecture/step.sh

git commit -q --amend -m "feat(verify): add extra module" -m "Reuse: std::vec"
expect_fail "weak Reuse: std::vec trailer" "error[weak-reuse-note]" \
  env STEP_BASE="$BASE_SHA" bash architecture/step.sh

# 3. Single-word known crate inside sentence (`Reuse: moka bounded TTL cache`) or `cesr::crypto::jwk` -> PASS!
git commit -q --amend -m "feat(verify): add extra module" -m "Reuse: moka bounded TTL cache"
expect_pass "valid Reuse: moka sentence trailer passes" \
  env STEP_BASE="$BASE_SHA" bash architecture/step.sh

git commit -q --amend -m "feat(verify): add extra module" -m "Reuse: cesr::crypto::jwk"
expect_pass "valid Reuse: cesr::crypto::jwk symbol trailer passes" \
  env STEP_BASE="$BASE_SHA" bash architecture/step.sh

# 3b. New module under `tools/*/src/` without `Reuse:` -> `error[reuse-note]`.
reset_branch
cat <<'EOF' > tools/helper/src/sub.rs
//! Extra tool module.
#[must_use]
pub const fn two() -> u32 {
    2
}
EOF
printf '\npub mod sub;\n' >> tools/helper/src/lib.rs
git add .
git commit -q -m "chore(tools): add tool module without reuse"
expect_fail "new tools module without Reuse trailer" "error[reuse-note]" \
  env STEP_BASE="$BASE_SHA" bash architecture/step.sh

# 4. 105 lines of inline `#[cfg(test)] mod tests` inside `tools/helper/src/lib.rs`
#    do NOT trigger `> 80` production `reuse-note`!
reset_branch
{
  printf '\n#[cfg(test)]\nmod tests {\n    use super::marker;\n'
  for i in $(seq 1 25); do
    printf '    #[test]\n    fn inline_case_%d() {\n        assert_eq!(marker(), 7);\n    }\n' "$i"
  done
  printf '}\n'
} >> tools/helper/src/lib.rs
git add .
git commit -q -m "test(tools): add 105 inline test lines under 200 test cap"
expect_pass "105 inline #[cfg(test)] lines do not count as >80 production lines" \
  env STEP_BASE="$BASE_SHA" bash architecture/step.sh

# 5. > 200 added test lines without `Reuse:` -> `error[test-reuse-note]`.
reset_branch
{
  for i in $(seq 1 55); do
    printf '#[test]\nfn generated_case_%d() {\n    assert_eq!(selo_verify::next_seq(%d), Some(%d));\n}\n' "$i" "$i" "$((i + 1))"
  done
} >> crates/verify/tests/basic.rs
git add .
git commit -q -m "test(verify): add 220 test lines without reuse trailer"
expect_fail ">200 test lines without Reuse trailer" "error[test-reuse-note]" \
  env STEP_BASE="$BASE_SHA" bash architecture/step.sh

# 6a. Real `TcpListener::bind` AST call in `tests/*.rs` without `TestLayer:` -> `error[test-heavy-harness]`.
reset_branch
cat <<'EOF' >> crates/verify/tests/basic.rs

#[test]
fn opens_tcp_listener() {
    let bound = std::net::TcpListener::bind("127.0.0.1:0");
    assert!(bound.is_ok());
}
EOF
git add .
git commit -q -m "test(verify): add real TcpListener::bind without TestLayer"
expect_fail "real TcpListener::bind without TestLayer" "error[test-heavy-harness]" \
  env STEP_BASE="$BASE_SHA" bash architecture/step.sh

# 6b. Real `UnixListener::bind` AST call in `tests/*.rs` without `TestLayer:` -> `error[test-heavy-harness]`.
reset_branch
cat <<'EOF' >> crates/verify/tests/basic.rs

#[cfg(unix)]
#[test]
fn opens_unix_listener() {
    let _ = std::os::unix::net::UnixListener::bind("/tmp/nonexistent-selftest-dir/sock");
}
EOF
git add .
git commit -q -m "test(verify): add real UnixListener::bind without TestLayer"
expect_fail "real UnixListener::bind without TestLayer" "error[test-heavy-harness]" \
  env STEP_BASE="$BASE_SHA" bash architecture/step.sh

# 6c. Real `TcpListener::bind` inside inline `#[cfg(test)] mod tests` in `tools/helper/src/lib.rs` -> `error[test-heavy-harness]`.
reset_branch
cat <<'EOF' >> tools/helper/src/lib.rs

#[cfg(test)]
mod tests {
    #[test]
    fn inline_live_bind() {
        let bound = std::net::TcpListener::bind("127.0.0.1:0");
        assert!(bound.is_ok());
    }
}
EOF
git add .
git commit -q -m "test(tools): add inline #[cfg(test)] TcpListener::bind without TestLayer"
expect_fail "inline #[cfg(test)] TcpListener::bind without TestLayer" "error[test-heavy-harness]" \
  env STEP_BASE="$BASE_SHA" bash architecture/step.sh

# 6d. Imported `Builder::new_current_thread()` / `runtime::Builder::new_multi_thread()` call sites -> `error[test-heavy-harness]`.
reset_branch
cat <<'EOF' >> crates/verify/tests/basic.rs

mod fake_tokio_rt {
    pub mod runtime {
        pub struct Builder;
        impl Builder {
            pub const fn new_current_thread() -> Self {
                Self
            }
        }
    }
}

use fake_tokio_rt::runtime::Builder;

#[test]
fn spawns_imported_runtime_builder() {
    let _b = Builder::new_current_thread();
}
EOF
git add .
git commit -q -m "test(verify): add imported Builder::new_current_thread without TestLayer"
expect_fail "imported Builder::new_current_thread without TestLayer" "error[test-heavy-harness]" \
  env STEP_BASE="$BASE_SHA" bash architecture/step.sh

# 6f. `use rcgen::...;` / `pub use zenoh::...;` imports and 3-segment `rcgen::KeyPair::generate()` calls -> `error[test-heavy-harness]`.
reset_branch
cat <<'EOF' >> crates/verify/tests/basic.rs

#[cfg(any())]
mod fake_rcgen_import {
    use rcgen::KeyPair;
}
EOF
git add .
git commit -q -m "test(verify): add use rcgen::KeyPair without TestLayer"
expect_fail "use rcgen::KeyPair without TestLayer" "error[test-heavy-harness]" \
  env STEP_BASE="$BASE_SHA" bash architecture/step.sh

reset_branch
cat <<'EOF' >> crates/verify/tests/basic.rs

#[cfg(any())]
mod fake_rcgen_three_segment {
    fn gen() {
        let _kp = rcgen::KeyPair::generate();
    }
}
EOF
git add .
git commit -q -m "test(verify): add 3-segment rcgen::KeyPair::generate without TestLayer"
expect_fail "3-segment rcgen::KeyPair::generate without TestLayer" "error[test-heavy-harness]" \
  env STEP_BASE="$BASE_SHA" bash architecture/step.sh

reset_branch
cat <<'EOF' >> crates/verify/tests/basic.rs

#[cfg(any())]
mod fake_pub_zenoh_import {
    pub use zenoh::Session;
}
EOF
git add .
git commit -q -m "test(verify): add pub use zenoh::Session without TestLayer"
expect_fail "pub use zenoh::Session without TestLayer" "error[test-heavy-harness]" \
  env STEP_BASE="$BASE_SHA" bash architecture/step.sh

# 6g. Failing `ast-grep` tool during ratchet scan OR line-count scan MUST fail closed with `error[step-internal]`!
reset_branch
cat <<'EOF' >> crates/verify/tests/basic.rs

#[test]
fn triggers_ratchet_scan() {
    let Some(v) = selo_verify::next_seq(1) else {
        unreachable!("overflow");
    };
    assert_eq!(v, 2);
}
EOF
git add .
git commit -q -m "test(verify): probe internal ast-grep failure"
REAL_AST_GREP="$(command -v ast-grep)"
SHIM_DIR="$TMP/broken-ast-grep"
mkdir -p "$SHIM_DIR"
cat <<EOF > "$SHIM_DIR/ast-grep"
#!/usr/bin/env bash
for arg in "\$@"; do
  if [[ "\$arg" == *"heavy-harness"* ]]; then
    exit 2
  fi
done
exec "$REAL_AST_GREP" "\$@"
EOF
chmod +x "$SHIM_DIR/ast-grep"
expect_fail "failing ast-grep during test ratchet fails closed" "error[step-internal]" \
  env PATH="$SHIM_DIR:$PATH" STEP_BASE="$BASE_SHA" bash architecture/step.sh

reset_branch
printf '\n/// Extra doc line.\n' >> tools/helper/src/lib.rs
git add .
git commit -q -m "feat(tools): probe line-count ast-grep failure"
SHIM_LC_DIR="$TMP/broken-lc-ast-grep"
mkdir -p "$SHIM_LC_DIR"
cat <<EOF > "$SHIM_LC_DIR/ast-grep"
#!/usr/bin/env bash
for arg in "\$@"; do
  if [[ "\$arg" == *"test-module"* ]]; then
    exit 2
  fi
done
exec "$REAL_AST_GREP" "\$@"
EOF
chmod +x "$SHIM_LC_DIR/ast-grep"
expect_fail "failing ast-grep during line-count masking fails closed" "error[step-internal]" \
  env PATH="$SHIM_LC_DIR:$PATH" STEP_BASE="$BASE_SHA" bash architecture/step.sh
# 6e. Production `#[cfg(not(test))]` function containing `unreachable!()` is NOT misclassified as test code!
reset_branch
cat <<'EOF' >> tools/helper/src/lib.rs

/// Production non-test helper under `cfg(not(test))`.
#[cfg(not(test))]
#[must_use]
pub fn prod_non_test_branch(v: Option<u32>) -> u32 {
    let Some(x) = v else {
        unreachable!("validated upstream");
    };
    x
}
EOF
git add .
git commit -q -m "feat(tools): add cfg(not(test)) production helper"
expect_pass "production #[cfg(not(test))] unreachable!() does not trigger test-unreachable" \
  env STEP_BASE="$BASE_SHA" bash architecture/step.sh

# 7a. Comments mentioning `TcpListener::bind` and `unreachable!()` + `git mv` of existing live test -> PASS!
reset_branch
git mv crates/verify/tests/existing_live.rs crates/verify/tests/renamed_live.rs
cat <<'EOF' >> crates/verify/tests/basic.rs
// Comment only: TcpListener::bind("127.0.0.1:0") and UnixListener::bind("/tmp/x") and unreachable!()
EOF
git add .
git commit -q -m "test(verify): rename live test file and add comment mentioning harness symbols"
expect_pass "git mv of live test + comment markers do not trigger false positives" \
  env STEP_BASE="$BASE_SHA" bash architecture/step.sh

# 7b. Real `unreachable!()` macro call in test file -> `error[test-unreachable]`.
reset_branch
cat <<'EOF' >> crates/verify/tests/basic.rs

#[test]
fn uses_unreachable_branch() {
    let Some(v) = selo_verify::next_seq(1) else {
        unreachable!("unexpected overflow");
    };
    assert_eq!(v, 2);
}
EOF
git add .
git commit -q -m "test(verify): add unreachable!() in test"
expect_fail "real unreachable!() in test fails ratchet" "error[test-unreachable]" \
  env STEP_BASE="$BASE_SHA" bash architecture/step.sh

# 8. Unbypassable `hand-rolled-jwk-json` (`"\"kty\":\"EC\""`) rejected EVEN WITH `Design:`!
reset_branch
cat <<'EOF' >> crates/verify/src/lib.rs

/// Static hand-rolled JWK snippet.
pub const BAD_JWK: &str = "{\"kty\":\"EC\",\"crv\":\"P-256\"}";
EOF
git add .
git commit -q -m "feat(verify): hand-roll JWK JSON" -m $'Reuse: cesr-rs\nDesign: try to bypass JWK JSON'
expect_fail "hand-rolled-jwk-json is unbypassable even with Design:" "error[actor-purity-ratchet]" \
  env STEP_BASE="$BASE_SHA" bash architecture/step.sh

# 9. `hand-rolled-dot-token-split` (`.split('.')`) fails without `Design:`, passes WITH `Design:`!
reset_branch
cat <<'EOF' >> crates/verify/src/lib.rs

/// Count DNS label segments.
#[must_use]
pub fn count_dns_labels(host: &str) -> usize {
    host.split('.').count()
}
EOF
git add .
git commit -q -m "feat(verify): add dot split without Design" -m "Reuse: cesr-rs"
expect_fail "hand-rolled-dot-token-split fails without Design:" "error[design-ratchet]" \
  env STEP_BASE="$BASE_SHA" bash architecture/step.sh

git commit -q --amend -m "feat(verify): add DNS label split" -m $'Reuse: cesr-rs\nDesign: non-JOSE DNS hostname label counter in #![no_std] fixture'
expect_pass "hand-rolled-dot-token-split passes when justified with Design:" \
  env STEP_BASE="$BASE_SHA" bash architecture/step.sh

# 10a. `ticket-map-worker` (`BTreeMap<SampleTicket, u64>`) fails without `Design:`.
reset_branch
cat <<'EOF' >> crates/verify/src/lib.rs

extern crate alloc;
use alloc::collections::BTreeMap;

/// Ticket type.
#[derive(Ord, PartialOrd, Eq, PartialEq)]
pub struct SampleTicket(pub u64);

/// Duplicate ticket-map worker anti-pattern.
pub struct CopyPastedWorker {
    /// Pending replies keyed by ticket.
    pub pending: BTreeMap<SampleTicket, u64>,
}
EOF
git add .
git commit -q -m "feat(verify): add copy-pasted ticket-map worker" -m "Reuse: cesr-rs"
expect_fail "ticket-map-worker fails without Design:" "error[design-ratchet]" \
  env STEP_BASE="$BASE_SHA" bash architecture/step.sh

# 10b. `hand-rolled-endian-codec` (`to_be_bytes()`) fails without `Design:`.
reset_branch
cat <<'EOF' >> crates/verify/src/lib.rs

/// Encode big-endian u64 manually.
#[must_use]
pub const fn manual_u64_be(v: u64) -> [u8; 8] {
    v.to_be_bytes()
}
EOF
git add .
git commit -q -m "feat(verify): hand-roll big-endian bytes" -m "Reuse: cesr-rs"
expect_fail "hand-rolled-endian-codec fails without Design:" "error[design-ratchet]" \
  env STEP_BASE="$BASE_SHA" bash architecture/step.sh

EXPECTED_FAILS=24
EXPECTED_PASSES=6
if (( FAILS != EXPECTED_FAILS || PASSES != EXPECTED_PASSES )); then
  echo "ANTIBLOAT SELFTEST FAIL: exact probe count mismatch (got fails=$FAILS passes=$PASSES, expected $EXPECTED_FAILS & $EXPECTED_PASSES)" >&2
  exit 1
fi

echo "STEP_ANTIBLOAT_SELFTEST: ALL ${FAILS} MUST-FAIL & ${PASSES} POSITIVE PROBES PASSED"
