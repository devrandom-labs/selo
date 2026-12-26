#!/usr/bin/env bash
# Single authoritative Selo v3.2 (§3.1) & HLD (§3.1) compile-time dependency-isolation gate.
# Invoked identically by `architecture/step.sh`, `just local-gate`, and `flake.nix` (`selo-layer-isolation`).
set -euo pipefail

OFFLINE_FLAG=()
if [[ "${1:-}" == "--offline" ]]; then
  OFFLINE_FLAG=(--offline)
fi

present_packages="$(
  cargo metadata --no-deps --format-version 1 --locked ${OFFLINE_FLAG[@]+"${OFFLINE_FLAG[@]}"} |
    jq -r '.packages[].name'
)"

# Exhaustiveness check (`M2`): every workspace package in `Cargo.toml` MUST be explicitly
# accounted for in this isolation policy so no newly added crate silently escapes review.
KNOWN_WORKSPACE_PACKAGES=(
  "selo-verify"
  "selo-core"
  "selo-schemas"
  "selo-bombay"
  "selo-actors"
  "selo-store-conformance"
  "selo-node"
  "selo-kms-pkcs11"
  "selo-push"
  "selo-gateway"
  "selo-dev"
  "selo-ffi"
  "selo-mobile"
  "selo-wasm"
  "mutants-gate"
  "selo-test-support"
)

is_known_pkg() {
  local needle="$1" known
  for known in "${KNOWN_WORKSPACE_PACKAGES[@]}"; do
    [[ "$needle" == "$known" ]] && return 0
  done
  return 1
}

failed=0

while IFS= read -r pkg; do
  [[ -n "$pkg" ]] || continue
  if ! is_known_pkg "$pkg"; then
    echo "error[layer-isolation]: workspace package '$pkg' has no dependency-isolation rule in architecture/layer-isolation.sh" >&2
    failed=1
  fi
done <<< "$present_packages"

has_pkg() {
  grep -qxF "$1" <<< "$present_packages"
}

check_forbidden() {
  local crate="$1"
  local pattern="$2"
  shift 2
  if ! has_pkg "$crate"; then
    return 0
  fi
  local tree matches
  if ! tree="$(cargo tree --locked ${OFFLINE_FLAG[@]+"${OFFLINE_FLAG[@]}"} -p "$crate" --edges normal,build --target all "$@")"; then
    echo "error[layer-isolation]: cargo tree failed for $crate ($*)" >&2
    failed=1
    return 0
  fi
  # Avoid `printf | grep -q` under `set -o pipefail` (which can suppress matches on SIGPIPE
  # for large `cargo tree` outputs > pipe buffer, `M1`).
  matches="$(grep -E "$pattern" <<< "$tree" || true)"
  if [[ -n "$matches" ]]; then
    echo "error[layer-isolation]: crate isolation violated for $crate ($*)" >&2
    printf '%s\n' "$matches" >&2
    failed=1
  fi
}

# Fail unless every package named `dependency` in the tree of `crate` is required directly by
# `sole_parent` and by nothing else.
check_only_beneath() {
  local crate="$1"
  local dependency="$2"
  local sole_parent="$3"
  shift 3
  if ! has_pkg "$crate"; then
    return 0
  fi
  local tree strays
  if ! tree="$(cargo tree --locked ${OFFLINE_FLAG[@]+"${OFFLINE_FLAG[@]}"} -p "$crate" --edges normal,build --target all --prefix depth "$@")"; then
    echo "error[layer-isolation]: cargo tree failed for $crate ($*)" >&2
    failed=1
    return 0
  fi
  # `--prefix depth` prints `<depth><name> v<version>`, parents before children.
  strays="$(awk -v dependency="$dependency" -v sole_parent="$sole_parent" '
    match($0, /^[0-9]+/) {
      depth = substr($0, 1, RLENGTH) + 0
      split(substr($0, RLENGTH + 1), words, " ")
      name[depth] = words[1]
      if (words[1] == dependency && (depth == 0 || name[depth - 1] != sole_parent)) {
        print "  " (depth == 0 ? "(root)" : name[depth - 1]) " -> " words[1] " " words[2]
      }
    }' <<< "$tree")"
  if [[ -n "$strays" ]]; then
    echo "error[layer-isolation]: $crate may reach $dependency only through $sole_parent ($*)" >&2
    printf '%s\n' "$strays" >&2
    failed=1
  fi
}

# Tier 1 (#![no_std] + alloc, wasm32-clean TCB Foundation; keri-codec uses no_std+alloc serde_json internally,
# while selo-verify itself forbids direct serde_json dependencies at depth 1)
verify_banned='(^|[[:space:]])(mnesis|tokio|bombay|zenoh|axum|fjall|sqlx|jsonschema|tracing|cryptoki)([-_][a-z0-9_-]+)? v'
verify_direct_banned='(^|[[:space:]])serde_json v'
core_banned='(^|[[:space:]])(mnesis|tokio|bombay|zenoh|axum|fjall|sqlx|jsonschema|tracing|cryptoki)([-_][a-z0-9_-]+)? v'

# Tier 2a (Schemas & Mesh Wire Contracts)
schemas_banned='(^|[[:space:]])(mnesis|tokio|bombay|zenoh|axum|fjall|sqlx|cryptoki)([-_][a-z0-9_-]+)? v'
bombay_banned='(^|[[:space:]])(axum|fjall|mnesis[-_]fjall|mnesis[-_]postgres|sqlx|cryptoki)([-_][a-z0-9_-]+)? v'

# Tier 2b (Pure Bombay Actors & Storage Conformance)
actors_banned='(^|[[:space:]])((axum|fjall|mnesis[-_]fjall|mnesis[-_]postgres|sqlx|cryptoki)([-_][a-z0-9_-]+)?|[a-z0-9_-]*kms[a-z0-9_-]*) v'
conformance_banned='(^|[[:space:]])(axum|cryptoki)([-_][a-z0-9_-]+)? v'

# Tier 3 (Infrastructure Binaries, Out-of-Process HSM Helper & Dev Sandbox)
# Note (`B6`): `selo-push` retains its strict HLD v2 zero-DB (`fjall`/`sqlx`) wall until
# `docs/high-level-design.md` and `AGENTS.md` explicitly authorize an isolated token store.
# `tower-http` is banned for `selo-node` too, by `check_only_beneath` below: `reqwest` cannot be
# built without its client-side redirect layer, and no other crate may bring it in.
node_banned='(^|[[:space:]])(axum|cryptoki|aws[-_]lc|tonic)([-_][a-z0-9_-]+)? v'
pkcs11_banned='(^|[[:space:]])(bombay|selo[-_]bombay|zenoh|mnesis|fjall|sqlx|axum|aws[-_]lc|tonic)([-_][a-z0-9_-]+)? v'
push_banned='(^|[[:space:]])(axum|fjall|mnesis[-_]fjall|mnesis[-_]postgres|sqlx|selo[-_]node|cryptoki)([-_][a-z0-9_-]+)? v'
gateway_banned='(^|[[:space:]])(fjall|mnesis[-_]fjall|mnesis[-_]postgres|sqlx|selo[-_]node|cryptoki)([-_][a-z0-9_-]+)? v'
dev_banned='(^|[[:space:]])(mnesis[-_]postgres|sqlx|cryptoki)([-_][a-z0-9_-]+)? v'

# Tier 4 (Client SDKs)
ffi_banned='(^|[[:space:]])(tokio|bombay|zenoh|fjall|mnesis|sqlx|axum|cryptoki)([-_][a-z0-9_-]+)? v'
mobile_banned='(^|[[:space:]])(axum|sqlx|mnesis[-_]postgres|cryptoki)([-_][a-z0-9_-]+)? v'
wasm_banned='(^|[[:space:]])(tokio|bombay|zenoh|fjall|mnesis|sqlx|axum|cryptoki)([-_][a-z0-9_-]+)? v'

check_forbidden selo-verify "$verify_banned" --no-default-features
check_forbidden selo-verify "$verify_banned"
check_forbidden selo-verify "$verify_banned" --all-features
check_forbidden selo-verify "$verify_direct_banned" --depth 1 --all-features

check_forbidden selo-core "$core_banned" --no-default-features
check_forbidden selo-core "$core_banned"
check_forbidden selo-core "$core_banned" --all-features

check_forbidden selo-schemas "$schemas_banned" --no-default-features
check_forbidden selo-schemas "$schemas_banned"
check_forbidden selo-schemas "$schemas_banned" --all-features

check_forbidden selo-bombay "$bombay_banned"
check_forbidden selo-bombay "$bombay_banned" --all-features

check_forbidden selo-actors "$actors_banned"
check_forbidden selo-actors "$actors_banned" --all-features

check_forbidden selo-store-conformance "$conformance_banned"
check_forbidden selo-store-conformance "$conformance_banned" --all-features

check_forbidden selo-node "$node_banned"
check_forbidden selo-node "$node_banned" --all-features
check_only_beneath selo-node tower-http reqwest
check_only_beneath selo-node tower-http reqwest --all-features

check_forbidden selo-kms-pkcs11 "$pkcs11_banned"
check_forbidden selo-kms-pkcs11 "$pkcs11_banned" --all-features

check_forbidden selo-push "$push_banned"
check_forbidden selo-push "$push_banned" --all-features

check_forbidden selo-gateway "$gateway_banned"
check_forbidden selo-gateway "$gateway_banned" --all-features

check_forbidden selo-dev "$dev_banned"
check_forbidden selo-dev "$dev_banned" --all-features

check_forbidden selo-ffi "$ffi_banned"
check_forbidden selo-ffi "$ffi_banned" --all-features

check_forbidden selo-mobile "$mobile_banned"
check_forbidden selo-mobile "$mobile_banned" --all-features

check_forbidden selo-wasm "$wasm_banned"
check_forbidden selo-wasm "$wasm_banned" --all-features

[[ "$failed" -eq 0 ]]
