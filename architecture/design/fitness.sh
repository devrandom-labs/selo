#!/usr/bin/env bash
# Book-grounded AST fitness functions (#1300) for a git revision across crates/.
# Usage: bash architecture/design/fitness.sh <rev> [scope...]
# Outputs sorted `<signal>\t<count>` lines for non-test Rust production files.
set -euo pipefail
export LC_ALL=C CDPATH=

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
rev=${1:?usage: fitness.sh <rev> [scope...]}
shift
scopes=("$@")
if (( ${#scopes[@]} == 0 )); then scopes=(crates); fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export GIT_INDEX_FILE="$work/index"
git read-tree "$rev"
mkdir "$work/tree"

excluded='(^|/)(tests|fuzz|benches|_entities)/'
rust_test='(^|/)(test|tests)[.]rs$'
git --literal-pathspecs ls-files --stage -z -- "${scopes[@]}" |
  awk -v RS='\0' -v ORS='\0' -v excluded="$excluded" -v rust_test="$rust_test" '
    /^100[0-7]{3} / {
      path = substr($0, index($0, "\t") + 1)
      if (path ~ /\.rs$/ && path !~ excluded && path !~ rust_test) print path
    }
  ' > "$work/files"

if [ ! -s "$work/files" ]; then exit 0; fi
git -c core.autocrlf=false checkout-index --prefix="$work/tree/" --stdin -z < "$work/files"

files=()
while IFS= read -r -d '' f; do files+=("$work/tree/$f"); done < "$work/files"

# Inline ast-grep suppressions and comment NULs must not hide fitness counts.
status=0
(
  cd "$work/tree"
  {
    git --literal-pathspecs grep --no-index --no-color -alzF \
      -e ast-grep-ignore -- . || {
      s=$?
      if (( s > 1 )); then exit "$s"; fi
    }
    while IFS= read -r -d '' f; do
      if awk 'BEGIN { RS = "\0"; found = 0 } RT != "" { found = 1; exit } END { exit !found }' "$f"; then
        printf '%s\0' "$f"
      fi
    done < "$work/files"
  } | sed -z 's#^[.]/##' | sort -zu
) > "$work/ignored" || status=$?
if (( status != 0 )); then exit "$status"; fi
while IFS= read -r -d '' f; do
  bash "$here/deignore.sh" --normalize-comment-nul "$work/tree/$f" > "$work/clean"
  mv "$work/clean" "$work/tree/$f"
done < "$work/ignored"

# Blank #[cfg(test)] mod bodies with the test-module rule that facts.sh uses, so
# test-only helpers inside src/ do not skew production counts.
jq -n --arg dir "$here" '{ruleDirs: [$dir]}' > "$work/sgconfig.yml"
if ! ast-grep scan --config "$work/sgconfig.yml" --filter '^test-module$' --update-all -- \
  "${files[@]}" > /dev/null 2>"$work/mask.log"; then
  cat "$work/mask.log" >&2
  exit 1
fi

# Count matching lines per file, so a file without a final newline cannot join
# its last line to the next file. grep exits 1 when nothing matches.
count_re() {
  { grep -aEh -- "$1" "${files[@]}" || (( $? == 1 )); } | awk 'END { print NR + 0 }'
}

# Hidden DTOs, counted with the design-review rules in rust.yml so that the
# discovery facts and this ratchet read the same syntax.
hidden_dto() {
  ast-grep scan --config "$work/sgconfig.yml" --filter '^dto-(tuple-field|tuple-index|suppressed-lint)$' \
    --json=stream -- "${files[@]}" |
    jq -rs '
      def rule($id): map(select(.ruleId == $id));
      def lint($name): rule("dto-suppressed-lint") | map(select((.metaVariables.single.LINT.text | ltrimstr("r#")) == $name));
      "deep-tuple-index\t\(rule("dto-tuple-index") | length)",
      "too-many-arguments-suppression\t\(lint("too_many_arguments") | length)",
      "tuple-struct-field\t\(rule("dto-tuple-field") | length)",
      "type-complexity-suppression\t\(lint("type_complexity") | length)"'
}

seqcst=$(count_re 'Ordering::SeqCst')
deref=$(count_re 'impl(<[^>]*>)?[[:space:]]+(std::ops::|core::ops::)?Deref[[:space:]]+for\b')

dyn_erasure=$(awk '
  /^[[:space:]]*\/\// { next }
  /(Box|Arc)<[[:space:]]*dyn[[:space:]]+/ {
    line = $0
    gsub(/(Box|Arc)<[[:space:]]*dyn[[:space:]]+(::)?(std|core)::error::Error([^>]*)/, "", line)
    if (line ~ /(Box|Arc)<[[:space:]]*dyn[[:space:]]+/) c++
  }
  END { print c + 0 }
' "${files[@]}")

raw_lock=$(awk '
  /^[[:space:]]*\/\// { next }
  /(^|[^[:alnum:]_])(Mutex|RwLock)</ { c++ }
  END { print c + 0 }
' "${files[@]}")

raw_spawn=$(awk '
  /^[[:space:]]*\/\// { next }
  /(^|[^[:alnum:]_])tokio::(task::)?spawn([^[:alnum:]_]|$)/ { c++ }
  END { print c + 0 }
' "${files[@]}")

manual_remote=$(awk '
  /^[[:space:]]*\/\// { next }
  /impl(<[^>]*>)?[[:space:]]+([A-Za-z0-9_]+::)*(RemoteActor|RemoteFanOutActor)(<[^>]*>)?[[:space:]]+for([[:space:]]|$)/ { c++ }
  END { print c + 0 }
' "${files[@]}")

# Ball-of-mud error enums (>= 6 #[from] attributes inside a single file).
bom=$(awk '
  FNR == 1 { if (c >= 6) total++; c = 0 }
  /#\[from\]/ { c++ }
  END { if (c >= 6) total++; print total + 0 }
' "${files[@]}")

# Hand-rolled JWK JSON key-material string formatting (use `cesr::crypto::jwk` / JOSE crates; unbypassable, zero new occurrences).
hand_rolled_jwk_json=$(awk '
  /^[[:space:]]*\/\// { next }
  /\\?"(crv|kty)\\?"[[:space:]]*:[[:space:]]*\\?"/ { c++ }
  END { print c + 0 }
' "${files[@]}")

# Dotted-token splitting (`.split('.')`, `.split(".")`, `.splitn(3, '.')`, `.split_once('.')`, etc.; prefer JOSE crates for JWS/JWE, justify non-JOSE DNS/label splits via `Design:`).
hand_rolled_dot_split=$(awk '
  /^[[:space:]]*\/\// { next }
  /\.(r)?split(n|_once)?\(([0-9]+,[[:space:]]*)?('\''\.'\''|"\.")\)/ { c++ }
  END { print c + 0 }
' "${files[@]}")

# Manual big/little-endian TLV byte packing (`(from|to)_(be|le)_bytes(`; prefer `ciborium`, `postcard`, or `LengthDelimitedCodec`).
hand_rolled_endian=$(awk '
  /^[[:space:]]*\/\// { next }
  /(^|[^[:alnum:]_])(from|to)_(be|le)_bytes\(/ { c++ }
  END { print c + 0 }
' "${files[@]}")

# OTP anti-ad-hoc actor signals (AGENTS.md rule #10), counted with the otp-*
# rules in rust.yml so multi-line headers and generics cannot evade a line regex:
# raw `impl Behavior` mailbox loops, `BTreeMap<*Ticket, ..>` ticket-map workers,
# unbounded `VecDeque<*Command>` struct fields, and App `.actor(..)` /
# `.actor_with(..)` registrations without a supervision marker in the app crates.
otp_signals() {
  ast-grep scan --config "$work/sgconfig.yml" \
    --filter '^otp-(raw-behavior-impl|ticket-map-worker|in-actor-command-queue|unsupervised-app-actor)$' \
    --json=stream -- "${files[@]}" |
    jq -rs --arg root "$work/tree/" '
      def rule($id): map(select(.ruleId == $id));
      def app_crate: (.file | ltrimstr($root)) | test("^crates/(node|gateway|push|dev|mobile)/src/");
      "in-actor-command-queue\t\(rule("otp-in-actor-command-queue") | length)",
      "raw-behavior-impl\t\(rule("otp-raw-behavior-impl") | length)",
      "ticket-map-worker\t\(rule("otp-ticket-map-worker") | length)",
      "unsupervised-app-actor\t\(rule("otp-unsupervised-app-actor") | map(select(app_crate)) | length)"'
}

dto=$(hidden_dto)
otp=$(otp_signals)

{
printf 'seqcst-ordering\t%s\n' "$seqcst"
printf 'deref-polymorphism\t%s\n' "$deref"
printf 'dyn-erasure\t%s\n' "$dyn_erasure"
printf 'raw-lock\t%s\n' "$raw_lock"
printf 'raw-tokio-spawn\t%s\n' "$raw_spawn"
printf 'manual-remote-actor\t%s\n' "$manual_remote"
printf 'ball-of-mud-error\t%s\n' "$bom"
printf 'hand-rolled-jwk-json\t%s\n' "$hand_rolled_jwk_json"
printf 'hand-rolled-dot-token-split\t%s\n' "$hand_rolled_dot_split"
printf 'hand-rolled-endian-codec\t%s\n' "$hand_rolled_endian"
printf '%s\n' "$dto"
printf '%s\n' "$otp"
} | sort
