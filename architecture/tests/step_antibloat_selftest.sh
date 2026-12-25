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
#  10. `hand-rolled-endian-codec` fails without `Design:`
#  11. Unbypassable OTP signals (even WITH `Design:`): `raw-behavior-impl` (incl. multi-line
#      `impl<Scope>\n Behavior for`), `ticket-map-worker` (incl. multi-line `BTreeMap<\n *Ticket`),
#      `in-actor-command-queue`, and `unsupervised-app-actor` (`.actor(..)` / `.actor_with(..)`)
#  12. Supervised registrations (`.supervise()`, `.workers(n).supervise()`, `VirtualActorsSpec`,
#      passivated `AggregateHosting`) and sliding-window `VecDeque<*Instant|*Said>` history PASS
#  13. `no-unsupervised-pool` (`.workers(n)` without `.supervise()`, `.unsupervised()`) and
#      `require-aggregate-passivation` reject via `ast-grep` and `error[ast-rules]`; pure
#      `#[cfg(test)]` modules stay exempt
set -euo pipefail
export LC_ALL=C GIT_PAGER=cat

HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
ARCH_ROOT="$(cd -- "$HERE/.." && pwd -P)"

TMP="$(mktemp -d)"
trap 'chmod -R u+w "$TMP" 2>/dev/null || true; rm -rf -- "$TMP"' EXIT

REPO="$TMP/repo"
mkdir -p "$REPO/crates/verify/src" "$REPO/crates/verify/tests" "$REPO/crates/node/src" "$REPO/tools/helper/src" "$REPO/fuzz" "$REPO/.cargo"
cp -R "$ARCH_ROOT" "$REPO/architecture"
chmod -R u+w "$REPO"

cat <<'EOF' > "$REPO/Cargo.toml"
[workspace]
resolver = "3"
members = ["crates/verify", "crates/node", "tools/helper"]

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

[[package]]
name = "selo-node"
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

cat <<'EOF' > "$REPO/crates/node/Cargo.toml"
[package]
name = "selo-node"
version = "0.1.0"
edition = "2024"

[lints]
workspace = true
EOF

# Bombay-shaped stand-ins so OTP registration probes compile against real `cargo clippy`.
cat <<'EOF' > "$REPO/crates/node/src/lib.rs"
//! Bombay-shaped registration fixture for OTP supervision probes.

/// Registration builder methods that Bombay offers on every actor.
pub trait Registration: Sized {
    /// Restart on failure.
    #[must_use]
    fn supervise(self) -> Self {
        self
    }
    /// Restart on failure within a bound.
    #[must_use]
    fn restart_limit(self, _maximum: u32) -> Self {
        self
    }
    /// Expose to remote callers.
    #[must_use]
    fn expose(self) -> Self {
        self
    }
    /// Expose a keyed registration to remote callers.
    #[must_use]
    fn expose_keyed(self) -> Self {
        self
    }
    /// Run `count` copies behind one FIFO queue.
    #[must_use]
    fn workers(self, _count: usize) -> Self {
        self
    }
    /// Run `count` copies behind a keyed queue.
    #[must_use]
    fn keyed_workers(self, _count: usize) -> Self {
        self
    }
    /// Opt out of restarts.
    #[must_use]
    fn unsupervised(self) -> Self {
        self
    }
    /// Passivate idle hosted entities.
    #[must_use]
    fn idle_passivate_after(self, _seconds: u64) -> Self {
        self
    }
}

impl<T> Registration for T {}

/// Application builder.
#[derive(Clone, Copy, Debug, Default)]
pub struct App;

impl App {
    /// Register one actor.
    #[must_use]
    pub fn actor<R>(self, _registration: R) -> Self {
        self
    }
    /// Register one actor built from the startup context.
    #[must_use]
    pub fn actor_with<F>(self, _build: F) -> Self {
        self
    }
}

/// Virtual actor registration.
#[derive(Clone, Copy, Debug)]
pub struct VirtualActorsSpec;

impl VirtualActorsSpec {
    /// Build virtual actors from a policy and a factory.
    #[must_use]
    pub fn with_factory<P, F>(_policy: P, _factory: F) -> Self {
        Self
    }
}

/// Hosted aggregate registration.
#[derive(Clone, Copy, Debug)]
pub struct AggregateHosting;

impl AggregateHosting {
    /// Host one aggregate.
    #[must_use]
    pub fn new<E>(_entity: E) -> Self {
        Self
    }
}

/// Supervised method actor.
#[derive(Clone, Copy, Debug)]
pub struct WitnessActor;

/// The supervised production topology.
#[must_use]
pub fn topology(app: App) -> App {
    app.actor(WitnessActor.supervise())
}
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
out_last=""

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
  out_last="$out"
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

# Unbypassable OTP probe: exact `error[actor-purity-ratchet]` naming the expected signal.
expect_hard_fail() {
  local label="$1" signal="$2"
  shift 2
  expect_fail "$label" "error[actor-purity-ratchet]" "$@"
  if ! grep -Eq -- "^  ${signal}: [0-9]+ -> [0-9]+ \(\+[0-9]+\)$" <<< "$out_last"; then
    echo "ANTIBLOAT SELFTEST FAIL [$label]: actor-purity-ratchet did not name signal '$signal'" >&2
    echo "$out_last" >&2
    exit 1
  fi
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

# 10. `hand-rolled-endian-codec` (`to_be_bytes()`) fails without `Design:`.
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

# 11a. `raw-behavior-impl`: a new raw `impl Behavior` mailbox loop is rejected EVEN WITH `Design:`.
reset_branch
cat <<'EOF' >> crates/verify/src/lib.rs

/// Raw mailbox behavior trait stand-in.
pub trait Behavior {}

/// Ad-hoc worker that bypasses canonical supervision.
pub struct MyAdHocWorker;

impl Behavior for MyAdHocWorker {}
EOF
git add .
git commit -q -m "feat(verify): add raw Behavior worker" -m $'Reuse: cesr-rs\nDesign: try to bypass raw Behavior ratchet'
expect_hard_fail "raw-behavior-impl is unbypassable even with Design:" "raw-behavior-impl" \
  env STEP_BASE="$BASE_SHA" bash architecture/step.sh

# 11b. Multi-line `impl<Scope>\n    Behavior\n    for Worker<Scope>` cannot evade the AST count.
reset_branch
cat <<'EOF' >> crates/verify/src/lib.rs

/// Raw mailbox behavior trait stand-in.
pub trait Behavior {}

/// Ad-hoc scoped worker.
pub struct ScopedWorker<Scope>(core::marker::PhantomData<Scope>);

impl<Scope>
    Behavior
    for ScopedWorker<Scope>
{
}
EOF
git add .
git commit -q -m "feat(verify): add multi-line raw Behavior worker" -m $'Reuse: cesr-rs\nDesign: try to split the impl header'
expect_hard_fail "multi-line raw-behavior-impl is unbypassable even with Design:" "raw-behavior-impl" \
  env STEP_BASE="$BASE_SHA" bash architecture/step.sh

# 11c. `ticket-map-worker`: `BTreeMap<MyTicket, ..>` is rejected EVEN WITH `Design:`.
reset_branch
cat <<'EOF' >> crates/verify/src/lib.rs

extern crate alloc;
use alloc::collections::BTreeMap;

/// Ticket type.
#[derive(Ord, PartialOrd, Eq, PartialEq)]
pub struct MyTicket(pub u64);

/// Duplicate ticket-map worker anti-pattern.
pub struct CopyPastedWorker {
    /// Pending replies keyed by ticket.
    pub pending: BTreeMap<MyTicket, u64>,
}
EOF
git add .
git commit -q -m "feat(verify): add copy-pasted ticket-map worker" -m $'Reuse: cesr-rs\nDesign: try to bypass ticket-map ratchet'
expect_hard_fail "ticket-map-worker is unbypassable even with Design:" "ticket-map-worker" \
  env STEP_BASE="$BASE_SHA" bash architecture/step.sh

# 11d. Multi-line `BTreeMap<\n    MyTicket,` cannot evade the AST count.
reset_branch
cat <<'EOF' >> crates/verify/src/lib.rs

extern crate alloc;
use alloc::collections::BTreeMap;

/// Ticket type.
#[derive(Ord, PartialOrd, Eq, PartialEq)]
pub struct MyTicket(pub u64);

/// Duplicate ticket-map worker split across lines.
pub struct SplitWorker {
    /// Pending replies keyed by ticket.
    pub pending: BTreeMap<
        MyTicket,
        u64,
    >,
}
EOF
git add .
git commit -q -m "feat(verify): add multi-line ticket-map worker" -m $'Reuse: cesr-rs\nDesign: try to split the generic arguments'
expect_hard_fail "multi-line ticket-map-worker is unbypassable even with Design:" "ticket-map-worker" \
  env STEP_BASE="$BASE_SHA" bash architecture/step.sh

# 11e. `in-actor-command-queue`: `queued: VecDeque<MyCommand>` is rejected EVEN WITH `Design:`.
reset_branch
cat <<'EOF' >> crates/verify/src/lib.rs

extern crate alloc;
use alloc::collections::VecDeque;

/// Command type.
pub struct MyCommand;

/// Actor that buffers commands in an unbounded in-actor queue.
pub struct QueueingActor {
    /// Commands waiting for the actor.
    pub queued: VecDeque<MyCommand>,
}
EOF
git add .
git commit -q -m "feat(verify): add in-actor command queue" -m $'Reuse: cesr-rs\nDesign: try to bypass command queue ratchet'
expect_hard_fail "in-actor-command-queue is unbypassable even with Design:" "in-actor-command-queue" \
  env STEP_BASE="$BASE_SHA" bash architecture/step.sh

# 11f. Sliding-window history `VecDeque<StoreInstant>` / `VecDeque<CommandSaid>` is NOT a command queue -> PASS.
reset_branch
cat <<'EOF' >> crates/verify/src/lib.rs

extern crate alloc;
use alloc::collections::VecDeque;

/// Store clock reading.
pub struct StoreInstant(pub u64);

/// Delivered command digest.
pub struct CommandSaid(pub u64);

/// Rolling rate-limit window.
pub struct RateWindow {
    /// Recent background deliveries.
    pub recent: VecDeque<StoreInstant>,
    /// Delivery order for dedup eviction.
    pub delivered: VecDeque<CommandSaid>,
}
EOF
git add .
git commit -q -m "feat(verify): add rolling rate window history" -m "Reuse: cesr-rs"
expect_pass "VecDeque<StoreInstant>/VecDeque<CommandSaid> history is not an in-actor command queue" \
  env STEP_BASE="$BASE_SHA" bash architecture/step.sh

# 11g. `unsupervised-app-actor`: `app.actor(MyActor)` in crates/node is rejected EVEN WITH `Design:`.
reset_branch
cat <<'EOF' >> crates/node/src/lib.rs

/// Unsupervised method actor.
#[derive(Clone, Copy, Debug)]
pub struct MyActor;

/// Ad-hoc topology.
#[must_use]
pub fn ad_hoc_topology(app: App) -> App {
    app.actor(MyActor)
}
EOF
git add .
git commit -q -m "feat(node): register unsupervised actor" -m $'Reuse: cesr-rs\nDesign: try to bypass supervision ratchet'
expect_hard_fail "unsupervised app.actor(MyActor) is unbypassable even with Design:" "unsupervised-app-actor" \
  env STEP_BASE="$BASE_SHA" bash architecture/step.sh

# 11h. `app.actor(MyIngress.expose())` without supervision is rejected EVEN WITH `Design:`.
reset_branch
cat <<'EOF' >> crates/node/src/lib.rs

/// Exposed ingress actor.
#[derive(Clone, Copy, Debug)]
pub struct MyIngress;

/// Ad-hoc exposed topology.
#[must_use]
pub fn ad_hoc_exposed_topology(app: App) -> App {
    app.actor(MyIngress.expose())
}
EOF
git add .
git commit -q -m "feat(node): register unsupervised exposed ingress" -m $'Reuse: cesr-rs\nDesign: try to bypass supervision ratchet'
expect_hard_fail "unsupervised app.actor(MyIngress.expose()) is unbypassable even with Design:" "unsupervised-app-actor" \
  env STEP_BASE="$BASE_SHA" bash architecture/step.sh

# 11i. `app.actor_with(|ctx| ..)` whose closure tail is unsupervised (a supervised `let` binding does not count).
reset_branch
cat <<'EOF' >> crates/node/src/lib.rs

/// Exposed ingress actor.
#[derive(Clone, Copy, Debug)]
pub struct MyIngress;

/// Ad-hoc closure topology.
#[must_use]
pub fn ad_hoc_closure_topology(app: App) -> App {
    app.actor_with(|_ctx: u8| {
        let _decoy = WitnessActor.supervise();
        MyIngress.expose()
    })
}
EOF
git add .
git commit -q -m "feat(node): register unsupervised actor_with closure" -m $'Reuse: cesr-rs\nDesign: try to hide behind a supervised let binding'
expect_hard_fail "unsupervised app.actor_with closure tail is unbypassable even with Design:" "unsupervised-app-actor" \
  env STEP_BASE="$BASE_SHA" bash architecture/step.sh

# 12. Canonical supervised registrations PASS step.sh and ast-grep.
reset_branch
cat <<'EOF' >> crates/node/src/lib.rs

/// Supervised pool and ingress actors.
#[derive(Clone, Copy, Debug)]
pub struct MyActor;

/// Device mailbox virtual actor.
#[derive(Clone, Copy, Debug)]
pub struct MyMailbox;

/// Hosted aggregate.
#[derive(Clone, Copy, Debug)]
pub struct MyEntity;

/// Canonical supervised topology.
#[must_use]
pub fn canonical_topology(app: App, policy: u8) -> App {
    app.actor(MyActor.supervise())
        .actor(MyActor.supervise().expose())
        .actor(MyActor.workers(4).supervise().expose())
        .actor(MyActor.keyed_workers(4).restart_limit(3).expose_keyed())
        .actor(VirtualActorsSpec::with_factory(policy, |_key: &u8| MyMailbox).expose_keyed())
        .actor(AggregateHosting::new(MyEntity).idle_passivate_after(30))
        .actor_with(|_ctx: u8| MyActor.supervise().expose())
}
EOF
git add .
git commit -q -m "feat(node): register canonical supervised topology" -m "Reuse: cesr-rs"
expect_pass "canonical supervised registrations pass step.sh" \
  env STEP_BASE="$BASE_SHA" bash architecture/step.sh
expect_pass "canonical supervised registrations pass ast-grep" \
  ast-grep scan --config architecture/sgconfig.yml --error crates

# 13a. `MyActor.workers(4)` WITHOUT `.supervise()` fails `no-unsupervised-pool` (ast-grep and step.sh).
reset_branch
cat <<'EOF' >> crates/node/src/lib.rs

/// Pool actor.
#[derive(Clone, Copy, Debug)]
pub struct MyActor;

/// Pool registration without supervision.
#[must_use]
pub fn unsupervised_pool() -> MyActor {
    MyActor.workers(4)
}
EOF
git add .
git commit -q -m "feat(node): build unsupervised pool" -m "Reuse: cesr-rs"
expect_fail "workers(n) without supervise fails ast-grep" "no-unsupervised-pool" \
  ast-grep scan --config architecture/sgconfig.yml --error crates
expect_fail "workers(n) without supervise fails step.sh" "error[ast-rules]" \
  env STEP_BASE="$BASE_SHA" bash architecture/step.sh

# 13b. `.unsupervised()` fails `no-unsupervised-pool` even after `.supervise()`.
reset_branch
cat <<'EOF' >> crates/node/src/lib.rs

/// Pool actor.
#[derive(Clone, Copy, Debug)]
pub struct MyActor;

/// Pool registration that opts out of restarts.
#[must_use]
pub fn opted_out_pool() -> MyActor {
    MyActor.workers(4).supervise().unsupervised()
}
EOF
git add .
git commit -q -m "feat(node): build opted-out pool" -m "Reuse: cesr-rs"
expect_fail ".unsupervised() fails ast-grep" "no-unsupervised-pool" \
  ast-grep scan --config architecture/sgconfig.yml --error crates

# 13c. `AggregateHosting::new(MyEntity)` WITHOUT `.idle_passivate_after(..)` fails `require-aggregate-passivation`.
reset_branch
cat <<'EOF' >> crates/node/src/lib.rs

/// Hosted aggregate.
#[derive(Clone, Copy, Debug)]
pub struct MyEntity;

/// Hosting that never passivates idle entities.
#[must_use]
pub fn unbounded_hosting() -> AggregateHosting {
    AggregateHosting::new(MyEntity)
}
EOF
git add .
git commit -q -m "feat(node): host aggregate without passivation" -m "Reuse: cesr-rs"
expect_fail "AggregateHosting::new without idle_passivate_after fails ast-grep" "require-aggregate-passivation" \
  ast-grep scan --config architecture/sgconfig.yml --error crates
expect_fail "AggregateHosting::new without idle_passivate_after fails step.sh" "error[ast-rules]" \
  env STEP_BASE="$BASE_SHA" bash architecture/step.sh

# 13d. Pure `#[cfg(test)]` modules stay exempt from both pool and passivation rules.
reset_branch
cat <<'EOF' >> crates/node/src/lib.rs

#[cfg(test)]
mod tests {
    use super::{AggregateHosting, Registration, WitnessActor};

    #[test]
    fn builds_test_only_pool_and_hosting() {
        let _pool = WitnessActor.workers(2);
        let _hosting = AggregateHosting::new(WitnessActor);
    }
}
EOF
git add .
git commit -q -m "test(node): build test-only pool and hosting" -m "Reuse: cesr-rs"
expect_pass "pure #[cfg(test)] pool and hosting are exempt from ast-grep OTP rules" \
  ast-grep scan --config architecture/sgconfig.yml --error crates

EXPECTED_FAILS=36
EXPECTED_PASSES=10
if (( FAILS != EXPECTED_FAILS || PASSES != EXPECTED_PASSES )); then
  echo "ANTIBLOAT SELFTEST FAIL: exact probe count mismatch (got fails=$FAILS passes=$PASSES, expected $EXPECTED_FAILS & $EXPECTED_PASSES)" >&2
  exit 1
fi

echo "STEP_ANTIBLOAT_SELFTEST: ALL ${FAILS} MUST-FAIL & ${PASSES} POSITIVE PROBES PASSED"
