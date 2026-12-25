#!/usr/bin/env bash
# Defect-Inversion Proof Verifier (Zero-Gaming Lock G3 & AGENTS.md Rule #7).
#
# Proves that a named regression/security test genuinely fails at runtime IN THE TEST
# ORACLE (either inside `tests/**`, inside an inline `#[cfg(test)]` module span, or via
# a non-panicking `Result::Err` test return — NEVER via a compile error, 0-test filter,
# passing tautological test, inline test edit, or panic in ANY production `src/` span!)
# when the guarded production fix is inverted, and passes when restored.
#
# Usage:
#   bash architecture/verify-inversion.sh <defect-patch-file> <package> <exact-test-path> [extra-cargo-args...]
set -euo pipefail
export GIT_PAGER=cat

if (( $# < 3 )); then
  echo "usage: verify-inversion.sh <defect-patch-file> <package> <exact-test-path> [extra-cargo-args...]" >&2
  exit 2
fi

PATCH_FILE="$1"
PACKAGE="$2"
TEST_FILTER="$3"
shift 3
EXTRA_ARGS=("$@")

ROOT="$(git rev-parse --show-toplevel)"
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
cd -- "$ROOT"

if [[ ! -f "$PATCH_FILE" ]]; then
  echo "error[inversion]: patch file not found: $PATCH_FILE" >&2
  exit 2
fi

if ! git diff --quiet -- crates/ || ! git diff --cached --quiet -- crates/; then
  echo "error[inversion]: working tree under crates/ must be clean before running verify-inversion.sh" >&2
  exit 2
fi

WORK_DIR="$(mktemp -d)"
restore_clean() {
  git checkout -- crates/ >/dev/null 2>&1 || true
  rm -rf -- "$WORK_DIR"
}
trap restore_clean EXIT

cat <<'EOF' > "$WORK_DIR/test-spans-sgconfig.yml"
ruleDirs:
  - rules
EOF
mkdir -p "$WORK_DIR/rules"
cat <<'EOF' > "$WORK_DIR/rules/inline-test-mod.yml"
id: inline-cfg-test-mod
language: Rust
utils:
  pure-cfg-test-attr:
    kind: attribute_item
    has:
      kind: attribute
      all:
        - has: {kind: identifier, regex: '^(r#)?cfg$'}
        - has:
            field: arguments
            kind: token_tree
            all:
              - has: {kind: identifier, regex: '^(r#)?(test|kani)$', stopBy: end}
              - not:
                  has:
                    stopBy: end
                    not:
                      any:
                        - {regex: '^(\(|\)|,)$'}
                        - {kind: token_tree}
                        - {kind: line_comment}
                        - {kind: block_comment}
                        - {kind: identifier, regex: '^(r#)?(test|kani|any)$'}
rule:
  kind: mod_item
  follows:
    matches: pure-cfg-test-attr
    stopBy:
      not:
        any:
          - {kind: attribute_item}
          - {kind: line_comment}
          - {kind: block_comment}
EOF

line_in_inline_test_mod() {
  local src_file="$1" line_no="$2" status=0
  ast-grep scan --config "$WORK_DIR/test-spans-sgconfig.yml" --json=stream -- \
    "$src_file" > "$WORK_DIR/inline_mods.jsonl" 2>/dev/null || status=$?
  if (( status > 1 )); then
    return 1
  fi
  local hits
  hits="$(jq -rs --argjson ln "$line_no" '
    map(select((.range.start.line + 1) <= $ln and $ln <= (.range.end.line + 1))) | length
  ' "$WORK_DIR/inline_mods.jsonl")"
  (( hits > 0 ))
}

is_oracle_source_path() {
  local p="$1"
  [[ "$p" =~ ^crates/store-conformance/src/.*\.rs$ ]] ||
  [[ "$p" =~ ^tools/test-support/src/.*\.rs$ ]] ||
  [[ "$p" =~ ^(tests|crates/[^/]+/tests|tools/[^/]+/tests|fuzz|sim-campaigns)/.*\.rs$ ]] ||
  [[ "$p" =~ (^|/)(test|tests)\.rs$ ]]
}

# Parse patch target paths via `git apply --numstat` (immune to `diff.mnemonicPrefix` `w/...`, B4).
PATCH_PATHS="$(git apply --numstat "$PATCH_FILE" | awk -F '\t' '{ print $3 }')"
if [[ -z "$PATCH_PATHS" ]]; then
  echo "error[inversion]: patch file modifies zero paths: $PATCH_FILE" >&2
  exit 1
fi

while IFS= read -r target; do
  [[ -n "$target" ]] || continue
  if [[ ! "$target" =~ ^crates/[^/]+/src/.*\.rs$ ]] ||
     [[ "$target" =~ (^|/)(tests|fuzz|benches)/ ]] ||
     is_oracle_source_path "$target"; then
    echo "error[inversion]: defect patch must modify only non-oracle production crates/*/src/*.rs files (found: $target)" >&2
    exit 1
  fi
done <<< "$PATCH_PATHS"

# Reject trivial crash-injection patches (`todo!`, `unimplemented!`, `panic!`, `unreachable!`, `abort`).
if awk '/^\+[^+]/ && /(^|[^A-Za-z0-9_])(todo|unimplemented|panic|unreachable)[[:space:]]*!|process::abort[[:space:]]*\(/ { found = 1 } END { exit (found ? 0 : 1) }' "$PATCH_FILE"; then
  echo "error[inversion-panic-patch]: defect patch may not inject todo!/unimplemented!/panic!/unreachable!/abort crashes" >&2
  exit 1
fi

echo "[inversion 1/5] Applying simulated defect patch: $PATCH_FILE"
git apply "$PATCH_FILE"

# Verify the applied patch did NOT touch any inline `#[cfg(test)]` / `#[cfg(kani)]` spans (`B4`)!
echo "[inversion 2/5] Verifying patch touches zero inline #[cfg(test)]/#[cfg(kani)] spans..."
HARNESS_ROLE=blue STEP_BASE=HEAD bash "$HERE/verify-antigame.sh"

echo "[inversion 3/5] Verifying simulated defect COMPILES cleanly (--no-run)..."
cargo test --locked -p "$PACKAGE" ${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"} --no-run

echo "[inversion 4/5] Verifying exact test '$TEST_FILTER' FAILS in the test oracle..."
if cargo test --locked -p "$PACKAGE" ${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"} "$TEST_FILTER" -- --exact --nocapture \
  > "$WORK_DIR/fail.log" 2>&1; then
  cat "$WORK_DIR/fail.log" >&2
  if grep -Fq "test ${TEST_FILTER} ... ok" "$WORK_DIR/fail.log"; then
    echo "error[fake-regression-test]: '$TEST_FILTER' PASSED even with the defect injected!" >&2
  else
    echo "error[inversion]: test filter '$TEST_FILTER' matched 0 tests (provide exact module::test_name)" >&2
  fi
  exit 1
fi

if ! grep -Fq "test ${TEST_FILTER} ... FAILED" "$WORK_DIR/fail.log"; then
  cat "$WORK_DIR/fail.log" >&2
  echo "error[inversion]: '$TEST_FILTER' did not execute and fail with 'test ${TEST_FILTER} ... FAILED' (check exact test path)" >&2
  exit 1
fi

# Extract every Rust panic location (`panicked at <path>:<line>:<col>:`).
#   - Oracle files (`crates/store-conformance/src/**`, `tools/test-support/src/**`,
#     `**/test.rs`, `**/tests.rs`, `tests/**`, `crates/*/tests/**`, `fuzz/**`) are checked
#     FIRST and always count as test-oracle assertion panics.
#   - Any other panic inside `crates/*/src/**` or `tools/*/src/**` (whether patched OR unpatched!)
#     is accepted ONLY if `<line>` falls inside an inline `#[cfg(test)]` module; otherwise it
#     is a production panic (`error[inversion-prod-panic]`).
#   - If ZERO panics occurred anywhere, accept standard Rust `#[test] -> Result<_, E>` failures
#     (`^Error: ` printed by libtest's `Termination` impl).
PANIC_LOCS="$(sed -nE 's/^.*panicked at (.+):([0-9]+):[0-9]+:.*$/\1\t\2/p' "$WORK_DIR/fail.log")"
if [[ -n "$PANIC_LOCS" ]]; then
  test_oracle_panics=0
  while IFS=$'\t' read -r pfile pline; do
    [[ -n "$pfile" && -n "$pline" ]] || continue
    norm_pfile="${pfile#"$ROOT"/}"
    norm_pfile="${norm_pfile#./}"
    if is_oracle_source_path "$norm_pfile"; then
      test_oracle_panics=$((test_oracle_panics + 1))
    elif [[ "$norm_pfile" =~ ^(crates|tools)/[^/]+/src/.*\.rs$ ]]; then
      if [[ -f "$norm_pfile" ]] && line_in_inline_test_mod "$norm_pfile" "$pline"; then
        test_oracle_panics=$((test_oracle_panics + 1))
      else
        cat "$WORK_DIR/fail.log" >&2
        echo "error[inversion-prod-panic]: failure panicked in production source '$norm_pfile:$pline' rather than in a test assertion!" >&2
        exit 1
      fi
    fi
  done <<< "$PANIC_LOCS"

  if (( test_oracle_panics == 0 )); then
    cat "$WORK_DIR/fail.log" >&2
    echo "error[inversion-prod-panic]: zero test-assertion panics observed in test modules" >&2
    exit 1
  fi
elif ! grep -Eq '^Error:[[:space:]]' "$WORK_DIR/fail.log"; then
  cat "$WORK_DIR/fail.log" >&2
  echo "error[inversion-prod-panic]: test failed without a test assertion panic or Result::Err failure" >&2
  exit 1
fi

echo "[inversion 5/5] Restoring production fix and verifying exact test '$TEST_FILTER' PASSES..."
git apply -R "$PATCH_FILE"
cargo test --locked -p "$PACKAGE" ${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"} "$TEST_FILTER" -- --exact --nocapture \
  > "$WORK_DIR/pass.log" 2>&1
if ! grep -Fq "test ${TEST_FILTER} ... ok" "$WORK_DIR/pass.log"; then
  cat "$WORK_DIR/pass.log" >&2
  echo "error[inversion]: '$TEST_FILTER' did not match any test when restored" >&2
  exit 1
fi

echo "DEFECT_INVERSION_PROOF: PASS (package=$PACKAGE test=$TEST_FILTER)"
