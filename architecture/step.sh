#!/usr/bin/env bash
# Step gate for Selo:
#   - keep rule edits separate from code unless justified (`Rules: <reason>`)
#   - stay in one lane via architecture/graph/lanes.jq unless justified (`Lanes: <reason>`)
#   - reject Claude attribution lines via architecture/attribution.sh
#   - reject hidden tuple-DTOs & suppressed DTO lints in changed production Rust
#     files (reusing architecture/design/rust.yml) and run the AST fitness ratchet
#   - enforce clippy cognitive complexity <= 15
#   - require `Oracle: <reason>` when test assertions are removed or changed
#   - enforce HLD §3.1 crate dependency isolation when manifests or lockfile change
set -euo pipefail

base=${STEP_BASE:-origin/main}
note=80
test_note=200
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
repo_root=$(git rev-parse --show-toplevel)
cd -- "$repo_root"

if ! git rev-parse --verify --quiet "$base^{commit}" > /dev/null; then
  echo "error[step-base]: base revision '$base' not found (failing closed)" >&2
  exit 1
fi

changed_files=$(git diff --no-renames --name-only "$base...HEAD")
merge_base=$(git merge-base "$base" HEAD)
failed=0

# 1. Rule files and code change in separate steps.
mixed=$(printf '%s\n' "$changed_files" | awk '
  /^(AGENTS\.md|CLAUDE\.md|\.agents\/|\.claude\/|\.githooks\/|architecture\/)/ { rules = 1 }
  /^(crates|tools|fuzz|packages|apps)\// { code = 1 }
  END { print (rules && code) + 0 }')

if [ "$mixed" -eq 1 ]; then
  rules_reasons=$(git log --format='%(trailers:key=Rules,valueonly,unfold)' "$base..HEAD")
  if ! grep -q '[^[:space:]]' <<< "$rules_reasons"; then
    echo "error[rules-alone]: this branch changes rule files and code together."
    echo "note: Source: AGENTS.md, Lanes & Workflow: change shared/rule files in a separate step."
    echo "      If a rule and its code must change together, add a commit trailer: Rules: <reason>"
    failed=1
  fi
fi

# 2. Stay in one lane (classified by architecture/graph/lanes.jq).
lane_list=$(printf '%s\n' "$changed_files" |
  jq -R -r -L "$here/graph" 'include "lanes"; select(. != "") | path_lane | select(. != "shared")' |
  sort -u)
lane_count=$(printf '%s\n' "$lane_list" | awk 'NF { n++ } END { print n + 0 }')

if [ "$lane_count" -gt 1 ]; then
  lane_reasons=$(git log --format='%(trailers:key=Lanes,valueonly,unfold)' "$base..HEAD")
  if ! grep -q '[^[:space:]]' <<< "$lane_reasons"; then
    echo "error[one-lane]: this branch changes multiple lanes ($(tr '\n' ' ' <<< "$lane_list" | sed 's/ $//')); a step stays in one lane."
    echo "note: Source: AGENTS.md, Lanes & Workflow (architecture/graph/lanes.jq)."
    echo "      If one shared change needs multiple lanes, add a commit trailer: Lanes: <reason>"
    failed=1
  fi
fi

# 3. No Claude attribution lines in commit messages.
attributed_status=0
attributed=$(bash "$here/attribution.sh" --commits "$base..HEAD") || attributed_status=$?
if [ "$attributed_status" -eq 1 ]; then
  echo "error[claude-attribution]: commit(s) carry a Claude co-author or generated-by line: ${attributed//$'\n'/ }"
  echo "note: Source: AGENTS.md, Copyright Ownership & External Contributions."
  echo "      Fix: reword those commit messages without the attribution line."
  failed=1
elif [ "$attributed_status" -ne 0 ]; then
  echo "error[claude-attribution]: architecture/attribution.sh could not check $base..HEAD (exit $attributed_status)"
  failed=1
fi

# 3a. Mandatory Crate Reuse & Zero Hand-Rolling Note (`error[reuse-note]`, `error[test-reuse-note]`, `error[weak-reuse-note]`).
test_file_path() {
  [[ $1 =~ ^(apps|crates|tools)/(.*/)?tests/.*[.]rs$ || $1 =~ ^(apps|crates|tools)/(.*/)?(test|tests)[.]rs$ || $1 =~ ^crates/store-conformance/src/.*[.]rs$ || $1 =~ ^tools/test-support/src/.*[.]rs$ || $1 =~ ^tests/.*[.]rs$ || $1 =~ ^fuzz/.*[.]rs$ ]]
}

prod_source_path() {
  [[ $1 =~ ^(crates|tools)/[^/]+/src/.*[.]rs$ ]] &&
    [[ ! $1 =~ ^(crates/store-conformance|tools/test-support)/ ]] &&
    [[ ! $1 =~ (^|/)(tests|fuzz|benches)/ && ! $1 =~ (^|/)(test|tests)[.]rs$ ]]
}

# Separate non-test production added lines from test-file + inline `#[cfg(test)]` added lines.
line_counts_status=0
set +e
line_counts_out=$(
  set -eo pipefail
  export LC_ALL=C
  tmp_cnt=$(mktemp -d)
  trap 'rm -rf -- "$tmp_cnt"' EXIT
  jq -n --arg dir "$here/design" '{ruleDirs: [$dir]}' > "$tmp_cnt/sgconfig.yml"
  : > "$tmp_cnt/empty.rs"
  src_sum=0
  test_sum=0
  numstat_added() {
    local st=0 out=""
    out=$(git diff --no-index --numstat -- "$1" "$2" 2>/dev/null) || st=$?
    if (( st > 1 )); then exit "$st"; fi
    awk '{ print ($1 ~ /^[0-9]+$/) ? $1 : 0 } END { if (NR == 0) print 0 }' <<< "$out"
  }
  mask_tests_in_blob() {
    local mode=$1 blob=$2 out_file=$3 mst=0
    if [[ $mode == 100* ]]; then
      git cat-file blob "$blob" > "$tmp_cnt/blob_in.rs" || exit 1
      ast-grep scan --config "$tmp_cnt/sgconfig.yml" --filter '^test-module$' --json=stream -- \
        "$tmp_cnt/blob_in.rs" > "$tmp_cnt/test_spans.jsonl" 2>/dev/null || mst=$?
      if (( mst > 1 )); then exit "$mst"; fi
      jq -rs '
        map([.range.start.line + 1, (.range.end.line + if .range.end.column > 0 then 1 else 0 end)])
        | sort_by(.[0], .[1])
        | map("\(.[0]) \(.[1])")
        | .[]
      ' "$tmp_cnt/test_spans.jsonl" > "$tmp_cnt/spans.txt" || exit 1
      if [[ -s "$tmp_cnt/spans.txt" ]]; then
        awk '
          NR == FNR { s[++n] = $1 + 0; e[n] = $2 + 0; next }
          {
            skip = 0
            for (i = 1; i <= n; i++) {
              if (FNR >= s[i] && FNR <= e[i]) { skip = 1; break }
            }
            if (!skip) print
          }
        ' "$tmp_cnt/spans.txt" "$tmp_cnt/blob_in.rs" > "$out_file" || exit 1
      else
        cp "$tmp_cnt/blob_in.rs" "$out_file" || exit 1
      fi
    else
      cp "$tmp_cnt/empty.rs" "$out_file" || exit 1
    fi
  }
  git diff --raw --no-abbrev --no-relative -z -M "$base...HEAD" > "$tmp_cnt/raw.diff" || exit 1
  while IFS= read -rd '' entry && IFS= read -rd '' old_path; do
    read -r old_mode new_mode old_blob new_blob status <<< "${entry#:}"
    path=$old_path
    if [[ $status == R* ]]; then IFS= read -rd '' path; fi
    [[ $path == *.rs ]] || continue
    if test_file_path "$path"; then
      if [[ $old_mode == 100* ]]; then git cat-file blob "$old_blob" > "$tmp_cnt/old_raw.rs" || exit 1; else cp "$tmp_cnt/empty.rs" "$tmp_cnt/old_raw.rs"; fi
      if [[ $new_mode == 100* ]]; then git cat-file blob "$new_blob" > "$tmp_cnt/new_raw.rs" || exit 1; else cp "$tmp_cnt/empty.rs" "$tmp_cnt/new_raw.rs"; fi
      add_raw=$(numstat_added "$tmp_cnt/old_raw.rs" "$tmp_cnt/new_raw.rs") || exit 1
      test_sum=$((test_sum + add_raw))
    elif prod_source_path "$path"; then
      if [[ $old_mode == 100* ]]; then git cat-file blob "$old_blob" > "$tmp_cnt/old_raw.rs" || exit 1; else cp "$tmp_cnt/empty.rs" "$tmp_cnt/old_raw.rs"; fi
      if [[ $new_mode == 100* ]]; then git cat-file blob "$new_blob" > "$tmp_cnt/new_raw.rs" || exit 1; else cp "$tmp_cnt/empty.rs" "$tmp_cnt/new_raw.rs"; fi
      add_raw=$(numstat_added "$tmp_cnt/old_raw.rs" "$tmp_cnt/new_raw.rs") || exit 1
      mask_tests_in_blob "$old_mode" "$old_blob" "$tmp_cnt/old_masked.rs"
      mask_tests_in_blob "$new_mode" "$new_blob" "$tmp_cnt/new_masked.rs"
      add_prod=$(numstat_added "$tmp_cnt/old_masked.rs" "$tmp_cnt/new_masked.rs") || exit 1
      src_sum=$((src_sum + add_prod))
      if (( add_raw > add_prod )); then
        test_sum=$((test_sum + add_raw - add_prod))
      fi
    fi
  done < "$tmp_cnt/raw.diff"
  printf '%d %d\n' "$src_sum" "$test_sum"
)
line_counts_status=$?
set -e
if (( line_counts_status != 0 )) || [[ ! "$line_counts_out" =~ ^[0-9]+[[:space:]]+[0-9]+$ ]]; then
  echo "error[step-internal]: failed to compute production/test added line counts" >&2
  exit 1
fi
read -r added_src added_tests <<< "$line_counts_out"

new_prod_modules=$(git diff -M --diff-filter=A --name-only "$base...HEAD" |
  awk '
    $0 ~ "^(crates|tools)/[^/]+/src/.*[.]rs$" &&
    $0 !~ "^(crates/store-conformance|tools/test-support)/" &&
    $0 !~ "(^|/)(tests|fuzz|benches)/" &&
    $0 !~ "(^|/)(test|tests)[.]rs$" { print }
  ')

# shellcheck disable=SC2016
if [ "$added_src" -gt "$note" ] || [ -n "$new_prod_modules" ] || [ "$added_tests" -gt "$test_note" ]; then
  reuse_lines=$(git log --format='%(trailers:key=Reuse,valueonly,unfold)' "$base..HEAD")
  if ! grep -q '[^[:space:]]' <<< "$reuse_lines"; then
    if [ -n "$new_prod_modules" ]; then
      echo "error[reuse-note]: this branch adds new production module(s) without a Reuse trailer: $(tr '\n' ' ' <<< "$new_prod_modules")"
      echo "note: Source: AGENTS.md rule #4 (Zero Hand-Rolling & Mandatory Crate Offloads)."
      echo "      Fix: wire and reuse devrandom-labs crates (cesr-rs, keri-*, mnesis*, bombay-rs) or"
      echo "           approved crates.io crates in Stage 1 before writing production code, then add:"
      echo "           Reuse: <crate/symbol used, or checked crates for any genuine domain primitive>"
    elif [ "$added_src" -gt "$note" ]; then
      echo "error[reuse-note]: this branch adds $added_src production lines without a Reuse trailer."
      echo "note: Source: AGENTS.md rule #4 (Zero Hand-Rolling & Mandatory Crate Offloads)."
      echo "      Fix: search and reuse devrandom-labs / crates.io crates, then add: Reuse: <crate/item>"
    else
      echo "error[test-reuse-note]: this branch adds $added_tests test/conformance lines without a Reuse trailer."
      echo "note: Source: AGENTS.md rule #7 (Layered Verification & Shared Fixtures)."
      echo "      Fix: prove state-machine/protocol invariants at Layer 0-2 and reuse selo-test-support /"
      echo "           selo-store-conformance / bombay::testing::sim, then add: Reuse: <fixture/crate used>"
    fi
    failed=1
  else
    curated_crates="cesr-rs keri-events keri-codec cesr-stream keri-rs mnesis mnesis-store mnesis-inmemory mnesis-fjall mnesis-postgres bombay-rs bombay-behavior bombay-zenoh selo-verify selo-core selo-schemas selo-bombay selo-actors selo-store-conformance selo-test-support selo-node selo-gateway selo-push selo-kms-pkcs11 selo-ffi selo-mobile selo-wasm selo-dev cryptoki rustix tokio-util ciborium postcard fluent-uri openidconnect oauth2 jsonwebtoken hickory-resolver moka governor lru uniffi wasm-bindgen serde-wasm-bindgen web-sys hpke argon2 hkdf aes-gcm zeroize secrecy subtle proptest bolero"
    lock_crates=$(
      {
        printf '%s\n' $curated_crates
        lock_files=$(git ls-files -- 'Cargo.lock' ':(glob)**/Cargo.lock')
        if [ -n "$lock_files" ]; then
          while IFS= read -r lf; do
            [ -f "$lf" ] || continue
            awk '
              /^\[\[package\]\][[:space:]]*$/ { in_pkg = 1; next }
              /^\[/ { in_pkg = 0; next }
              in_pkg && /^name[[:space:]]*=[[:space:]]*"[A-Za-z0-9_-]+"[[:space:]]*$/ {
                line = $0; sub(/^[^"]*"/, "", line); sub(/".*$/, "", line); print line
              }
            ' "$lf"
          done <<< "$lock_files"
        fi
        toml_files=$(git ls-files -- 'Cargo.toml' ':(glob)**/Cargo.toml')
        if [ -n "$toml_files" ]; then
          while IFS= read -r tf; do
            [ -f "$tf" ] || continue
            awk '
              /^\[lib\][[:space:]]*$/ { in_lib = 1; next }
              /^\[package\][[:space:]]*$/ { in_lib = 1; next }
              /^\[/ { in_lib = 0; next }
              in_lib && /^name[[:space:]]*=[[:space:]]*"[A-Za-z0-9_-]+"[[:space:]]*$/ {
                line = $0; sub(/^[^"]*"/, "", line); sub(/".*$/, "", line); print line
              }
            ' "$tf"
          done <<< "$toml_files"
        fi
      } | sort -u
    )
    tracked_rs=$(git ls-tree -r --name-only "$merge_base" -- '*.rs')
    if ! env LC_ALL=C awk -v curated_list="$curated_crates" -v lock_list="$lock_crates" -v tracked_list="$tracked_rs" '
      function norm_ident(s,    r) {
        r = tolower(s)
        gsub(/-/, "_", r)
        return r
      }
      function add_alias(name, is_curated,    low, id, stripped) {
        low = tolower(name)
        id = norm_ident(low)
        all_pkg[low] = 1
        all_ident[id] = 1
        if (is_curated) {
          prose_pkg[low] = 1
          prose_pkg[id] = 1
        } else if (low ~ /^[a-z][a-z0-9]*(-[a-z0-9]+)+$/) {
          prose_pkg[low] = 1
        }
        stripped = low
        if (sub(/-rs$/, "", stripped) && stripped != "") {
          all_ident[norm_ident(stripped)] = 1
        }
      }
      BEGIN {
        n = split(curated_list, citems, /[[:space:]]+/)
        for (i = 1; i <= n; i++) if (citems[i] != "") add_alias(citems[i], 1)
        n = split(lock_list, litems, "\n")
        for (i = 1; i <= n; i++) if (litems[i] != "") add_alias(litems[i], 0)
        n = split(tracked_list, titems, "\n")
        for (i = 1; i <= n; i++) if (titems[i] != "") tracked[titems[i]] = 1
      }
      function is_placeholder_tok(tok) {
        return (tok ~ /^(none|na|n-a|nothing|nil|null|empty|todo|tbd|not-needed|not-applicable|standard-library|stdlib|std|core|alloc|project-specific|built-in|builtin|in-memory|custom|hand-rolled|mine|self|super)$/)
      }
      function has_prose_crate(text,    rest, tok) {
        rest = tolower(text)
        while (match(rest, /[a-z][a-z0-9_-]*/)) {
          tok = substr(rest, RSTART, RLENGTH)
          if (!is_placeholder_tok(tok) && (tok in prose_pkg)) return 1
          rest = substr(rest, RSTART + RLENGTH)
        }
        return 0
      }
      function has_backticked_known_crate(text,    rest, inner, root) {
        rest = text
        while (match(rest, /`[A-Za-z0-9_:-]+`/)) {
          inner = tolower(substr(rest, RSTART + 1, RLENGTH - 2))
          root = inner
          sub(/::.*$/, "", root)
          if (!is_placeholder_tok(inner) && !is_placeholder_tok(root) &&
              ((inner in all_pkg) || (norm_ident(inner) in all_ident) || (norm_ident(root) in all_ident))) {
            return 1
          }
          rest = substr(rest, RSTART + RLENGTH)
        }
        if (tolower(text) ~ /crates\.io\/crates\/[a-z][a-z0-9_-]+/) return 1
        return 0
      }
      function has_known_crate_symbol(text,    rest, seg, root) {
        rest = text
        while (match(rest, /[A-Za-z_][A-Za-z0-9_]*(::[A-Za-z_][A-Za-z0-9_]*)+/)) {
          seg = substr(rest, RSTART, RLENGTH)
          root = norm_ident(seg)
          sub(/::.*$/, "", root)
          if (!is_placeholder_tok(root) && (root in all_ident)) return 1
          rest = substr(rest, RSTART + RLENGTH)
        }
        return 0
      }
      function has_tracked_repo_file(text,    rest, p) {
        rest = text
        while (match(rest, /(crates|tools|tests|fuzz)\/[A-Za-z0-9_./-]+\.rs/)) {
          p = substr(rest, RSTART, RLENGTH)
          if (p in tracked) return 1
          rest = substr(rest, RSTART + RLENGTH)
        }
        return 0
      }
      {
        raw = $0
        gsub(/^[[:space:]]+|[[:space:].]+$/, "", raw)
        if (raw == "") next
        low = tolower(raw)
        if (low ~ /^(none|n\/a|na|not[[:space:]]+(needed|applicable)|nothing|nil|todo|tbd)([[:space:]].*)?$/) next
        if ((!is_placeholder_tok(low) && ((low in all_pkg) || (norm_ident(low) in all_ident))) ||
            has_prose_crate(raw) ||
            has_backticked_known_crate(raw) ||
            has_known_crate_symbol(raw) ||
            has_tracked_repo_file(raw)) {
          ok = 1
        }
      }
      END { exit (ok ? 0 : 1) }
    ' <<< "$reuse_lines"; then
      echo "error[weak-reuse-note]: Reuse trailer lacks a concrete known crate, tracked fixture file, or crate::symbol."
      echo "note: Source: AGENTS.md rule #4. Name the concrete crate or symbol (e.g. Reuse: cesr::crypto::jwk,"
      echo "      Reuse: tokio_util::codec::LengthDelimitedCodec, Reuse: moka, Reuse: selo-store-conformance)."
      failed=1
    fi
  fi
fi

# 3b. Run Selo AST rules (`architecture/sgconfig.yml`, including `no-actor-escape`)
#     and static anti-gaming locks (`architecture/verify-antigame.sh`) when Rust, rules, or mutants config change.
if printf '%s\n' "$changed_files" | grep -Eq '^(crates|tools|fuzz)/.*\.rs$|^architecture/(sgconfig\.yml|verify-antigame\.sh|rules/.*\.yml)$|^\.cargo/mutants'; then
  if ! ast-grep scan --config "$here/sgconfig.yml" --error crates tools fuzz; then
    echo "error[ast-rules]: ast-grep architecture rules failed"
    failed=1
  fi
  if ! HARNESS_ROLE=check STEP_BASE="$base" bash "$here/verify-antigame.sh"; then
    echo "error[antigame]: anti-gaming checks failed"
    failed=1
  fi
fi

# 4. Hidden tuple-DTOs & suppressed DTO lints in changed production Rust files.
production_path() {
  [[ $1 =~ ^crates/[^/]+/src/.*[.]rs$ ]] &&
    [[ ! $1 =~ (^|/)(tests|fuzz|benches)/ && ! $1 =~ (^|/)(test|tests)[.]rs$ ]]
}

hook_source() {
  git cat-file blob "$1" | bash "$here/design/deignore.sh" --normalize-comment-nul
}

changed_ranges() {
  if [[ $1 != 100* ]]; then
    git cat-file blob "$3" | awk 'END { if (NR) print 1, NR }'
    return
  fi
  git diff --text --no-color --no-ext-diff --no-textconv -U0 --inter-hunk-context=0 "$2" "$3" |
    awk '/^@@ -[0-9]/ {
      fields = split(substr($3, 2), range, ",")
      count = fields == 1 ? 1 : range[2]
      if (count > 0) print range[1], range[1] + count - 1
    }'
}

non_test_line_count() {
  local blob=$1 target="$work/count_source.rs" status=0 total_lines test_lines
  git cat-file blob "$blob" > "$target"
  total_lines=$(awk 'END { print NR + 0 }' "$target")
  ast-grep scan --config "$work/sgconfig.yml" --filter '^test-module$' --json=stream -- \
    "$target" > "$work/count_test_mods.jsonl" 2>"$work/mask.log" || status=$?
  if (( status > 1 )); then
    cat "$work/mask.log" >&2
    return 1
  fi
  test_lines=$(jq -rs '
    map([.range.start.line, .range.end.line])
    | sort_by(.[0], .[1])
    | reduce .[] as $iv ([];
        if (length == 0) or ($iv[0] > .[-1][1]) then . + [$iv]
        elif $iv[1] > .[-1][1] then .[:-1] + [[.[-1][0], $iv[1]]]
        else .
        end
      )
    | map(.[1] - .[0])
    | add // 0
  ' "$work/count_test_mods.jsonl")
  printf '%d\n' "$((total_lines - test_lines))"
}

dto_findings() {
  git diff --raw --no-abbrev --no-relative -z -M "$base...HEAD" | (
    set -eo pipefail
    export LC_ALL=C
    work=
    trap 'if [[ -n $work ]]; then rm -rf -- "$work"; fi' EXIT
    god_files=()
    while IFS= read -rd '' entry && IFS= read -rd '' old_path; do
      read -r old_mode new_mode old_blob new_blob status <<< "${entry#:}"
      path=$old_path
      if [[ $status == R* ]]; then IFS= read -rd '' path; fi
      if [[ $new_mode == 100* ]] && production_path "$path"; then
        if [[ $old_blob == "$new_blob" && $old_path == "$path" ]]; then continue; fi
        if [[ -z $work ]]; then
          work=$(mktemp -d)
          jq -n --arg dir "$here/design" '{ruleDirs: [$dir]}' > "$work/sgconfig.yml"
        fi
        new_lines=$(non_test_line_count "$new_blob")
        if (( new_lines > 1000 )); then
          old_lines=0
          if [[ $old_mode == 100* ]] && production_path "$old_path"; then
            old_lines=$(non_test_line_count "$old_blob")
          fi
          if (( new_lines > old_lines )); then
            god_files+=("  $path ($old_lines -> $new_lines non-test production lines)")
          fi
        fi
        hook_source "$new_blob" > "$work/source.rs"
        mask_status=0
        ast-grep scan --config "$work/sgconfig.yml" --filter '^test-module$' --update-all -- "$work/source.rs" > /dev/null 2>"$work/mask.log" || mask_status=$?
        if (( mask_status > 1 )); then
          cat "$work/mask.log" >&2
          exit "$mask_status"
        fi
        if production_path "$old_path" && [[ $old_blob != "$new_blob" ]]; then
          ranges=$(changed_ranges "$old_mode" "$old_blob" "$new_blob")
        else
          # New file or renamed from non-production: scan the full blob.
          ranges=$(git cat-file blob "$new_blob" | awk 'END { if (NR) print 1, NR }')
        fi
        [[ -n $ranges ]] || continue
        scan_status=0
        ast-grep scan --config "$work/sgconfig.yml" --filter '^dto-(tuple-field|tuple-return|suppressed-lint|tuple-index)$' --json=stream -- "$work/source.rs" > "$work/dto.jsonl" 2>"$work/scan.log" || scan_status=$?
        if (( scan_status > 1 )); then
          cat "$work/scan.log" >&2
          exit "$scan_status"
        fi
        printf '%s\n' "$ranges" > "$work/ranges.txt"
        jq -rs --arg file "$path" --rawfile ranges "$work/ranges.txt" '
          ($ranges | rtrimstr("\n") | split("\n") | map(select(. != "") | split(" ") | map(tonumber))) as $hunks
          | map(
              . as $m
              | .ruleId as $rule
              | ([.range, (.metaVariables.single.OWNER.range // empty), (.metaVariables.single.SCOPE.range // empty)]) as $spans
              | ($spans | map(.start.line) | min + 1) as $first
              | ($spans | map(.end.line + if .end.column > 0 then 1 else 0 end) | max) as $last
              | ($rule == "dto-suppressed-lint" and .metaVariables.single.OWNER == null and .metaVariables.single.SCOPE == null) as $file_wide
              | select(
                  if $file_wide then ($hunks | length > 0)
                  else any($hunks[]; .[0] <= $last and .[1] >= $first)
                  end
                )
              | ((.metaVariables.single.NAME.text // .metaVariables.single.LINT.text // .metaVariables.single.IDX.text // "") | ltrimstr("r#")) as $sym
              | {rule: $rule, first: $first, sym: $sym}
            )
          | unique[]
          | "error[hidden-tuple-dto]: \(.rule) at \($file):\(.first)\(if .sym != "" then " (\(.sym))" else "" end)",
            "note: Source: AGENTS.md rule #5. Extract a named domain type instead of positional tuples or clippy DTO suppressions."
        ' "$work/dto.jsonl"
      fi
    done
    if (( ${#god_files[@]} > 0 )); then
      echo 'error[god-file]: production Rust file(s) exceed 1000 non-test lines and grew (zero Design: bypass):'
      printf '%s\n' "${god_files[@]}"
      echo 'note: Source: AGENTS.md rule #10. Decompose into focused submodules or delete superseded wrappers.'
    fi
  )
}

dto=$(dto_findings)
if [[ -n $dto ]]; then
  printf '%s\n' "$dto"
  failed=1
fi

# 4b. Test `unreachable!()` and heavy live-harness ratchets across changed test files and inline `#[cfg(test)]` code (`HEAD` vs `$merge_base`, rename-aware & AST-parsed so comments/strings never trigger false positives).
if printf '%s\n' "$changed_files" | grep -Eq '\.rs$'; then
  test_ratchet_status=0
  set +e
  test_ratchet_out=$(
    set -eo pipefail
    export LC_ALL=C
    tw=$(mktemp -d)
    trap 'rm -rf -- "$tw"' EXIT
    mkdir -p "$tw/rules"
    cat <<'EOF_SG' > "$tw/sgconfig.yml"
ruleDirs:
  - rules
EOF_SG
    cat <<'EOF_RULES' > "$tw/rules/test-ratchets.yml"
id: test-file-unreachable
language: Rust
rule:
  kind: macro_invocation
  has:
    field: macro
    any:
      - {kind: identifier, regex: '^(r#)?unreachable$'}
      - kind: scoped_identifier
        has:
          field: name
          kind: identifier
          regex: '^(r#)?unreachable$'
---
id: inline-test-unreachable
language: Rust
utils:
  strict-test-attr:
    kind: attribute_item
    has:
      kind: attribute
      any:
        - all:
            - has: {kind: identifier, regex: '^(r#)?cfg$'}
            - has:
                field: arguments
                kind: token_tree
                all:
                  - has: {kind: identifier, regex: '^(r#)?test$'}
                  - not:
                      has:
                        not:
                          any:
                            - {regex: '^(\(|\)|,)$'}
                            - {kind: 'line_comment, block_comment'}
                            - {kind: identifier, regex: '^(r#)?test$'}
        - all:
            - not: {has: {kind: identifier, regex: '^(r#)?(cfg|cfg_attr)$'}}
            - any:
                - has: {kind: identifier, regex: '^(r#)?test$'}
                - has:
                    kind: scoped_identifier
                    has: {field: name, kind: identifier, regex: '^(r#)?test$'}
  inline-test-item:
    any:
      - {kind: mod_item}
      - {kind: function_item}
      - {kind: impl_item}
    follows:
      matches: strict-test-attr
      stopBy:
        not:
          any:
            - {kind: attribute_item}
            - {kind: line_comment}
            - {kind: block_comment}
rule:
  kind: macro_invocation
  inside:
    matches: inline-test-item
    stopBy: end
  has:
    field: macro
    any:
      - {kind: identifier, regex: '^(r#)?unreachable$'}
      - kind: scoped_identifier
        has:
          field: name
          kind: identifier
          regex: '^(r#)?unreachable$'
---
id: test-file-heavy-harness
language: Rust
utils:
  heavy-expr-or-import:
    any:
      - kind: use_declaration
        regex: '(^|[^A-Za-z0-9_])(::[[:space:]]*)?(rcgen|zenoh)(::|[[:space:]]+as[[:space:]]+|;|[[:space:]]*\})'
      - all:
          - not: {inside: {kind: use_declaration, stopBy: end}}
          - any:
              - kind: scoped_identifier
                any:
                  - regex: '(^|::)(TcpListener|UnixListener)::bind$'
                  - regex: '(^|::)Builder::(new_multi_thread|new_current_thread)$'
                  - regex: '(^|::)zenoh::open$'
                  - all:
                      - not: {inside: {any: [{kind: scoped_identifier}, {kind: scoped_type_identifier}]}}
                      - regex: '^(::[[:space:]]*)?rcgen::'
              - all:
                  - kind: scoped_type_identifier
                  - not: {inside: {any: [{kind: scoped_identifier}, {kind: scoped_type_identifier}]}}
                  - any:
                      - regex: '(^|::)(tokio::)?runtime::Builder$'
                      - regex: '^(::[[:space:]]*)?rcgen::'
rule:
  matches: heavy-expr-or-import
---
id: inline-test-heavy-harness
language: Rust
utils:
  strict-test-attr:
    kind: attribute_item
    has:
      kind: attribute
      any:
        - all:
            - has: {kind: identifier, regex: '^(r#)?cfg$'}
            - has:
                field: arguments
                kind: token_tree
                all:
                  - has: {kind: identifier, regex: '^(r#)?test$'}
                  - not:
                      has:
                        not:
                          any:
                            - {regex: '^(\(|\)|,)$'}
                            - {kind: 'line_comment, block_comment'}
                            - {kind: identifier, regex: '^(r#)?test$'}
        - all:
            - not: {has: {kind: identifier, regex: '^(r#)?(cfg|cfg_attr)$'}}
            - any:
                - has: {kind: identifier, regex: '^(r#)?test$'}
                - has:
                    kind: scoped_identifier
                    has: {field: name, kind: identifier, regex: '^(r#)?test$'}
  inline-test-item:
    any:
      - {kind: mod_item}
      - {kind: function_item}
      - {kind: impl_item}
    follows:
      matches: strict-test-attr
      stopBy:
        not:
          any:
            - {kind: attribute_item}
            - {kind: line_comment}
            - {kind: block_comment}
  heavy-expr-or-import:
    any:
      - kind: use_declaration
        regex: '(^|[^A-Za-z0-9_])(::[[:space:]]*)?(rcgen|zenoh)(::|[[:space:]]+as[[:space:]]+|;|[[:space:]]*\})'
      - all:
          - not: {inside: {kind: use_declaration, stopBy: end}}
          - any:
              - kind: scoped_identifier
                any:
                  - regex: '(^|::)(TcpListener|UnixListener)::bind$'
                  - regex: '(^|::)Builder::(new_multi_thread|new_current_thread)$'
                  - regex: '(^|::)zenoh::open$'
                  - all:
                      - not: {inside: {any: [{kind: scoped_identifier}, {kind: scoped_type_identifier}]}}
                      - regex: '^(::[[:space:]]*)?rcgen::'
              - all:
                  - kind: scoped_type_identifier
                  - not: {inside: {any: [{kind: scoped_identifier}, {kind: scoped_type_identifier}]}}
                  - any:
                      - regex: '(^|::)(tokio::)?runtime::Builder$'
                      - regex: '^(::[[:space:]]*)?rcgen::'
rule:
  inside:
    matches: inline-test-item
    stopBy: end
  matches: heavy-expr-or-import
EOF_RULES
    scan_blob_counts() {
      local mode=$1 blob=$2 p=$3 filter_prefix="" st=0
      if [[ $mode != 100* ]]; then
        printf '0 0\n'
        return 0
      fi
      if test_file_path "$p"; then
        filter_prefix="test-file"
      elif prod_source_path "$p"; then
        filter_prefix="inline-test"
      else
        printf '0 0\n'
        return 0
      fi
      git cat-file blob "$blob" > "$tw/target.rs" || exit 1
      ast-grep scan --config "$tw/sgconfig.yml" --filter "^${filter_prefix}-(unreachable|heavy-harness)$" \
        --json=stream -- "$tw/target.rs" > "$tw/matches.jsonl" 2>/dev/null || st=$?
      if (( st > 1 )); then exit "$st"; fi
      jq -rs --arg u "${filter_prefix}-unreachable" --arg h "${filter_prefix}-heavy-harness" '
        "\(map(select(.ruleId == $u)) | length) \(map(select(.ruleId == $h)) | length)"
      ' "$tw/matches.jsonl" || exit 1
    }
    bu=0; hu=0; bh=0; hh=0
    git diff --raw --no-abbrev --no-relative -z -M "$base...HEAD" > "$tw/raw.diff" || exit 1
    while IFS= read -rd '' entry && IFS= read -rd '' old_path; do
      read -r old_mode new_mode old_blob new_blob status <<< "${entry#:}"
      path=$old_path
      if [[ $status == R* ]]; then IFS= read -rd '' path; fi
      [[ $old_path == *.rs || $path == *.rs ]] || continue
      if [[ $old_blob == "$new_blob" ]] && {
        { test_file_path "$old_path" && test_file_path "$path"; } ||
        { prod_source_path "$old_path" && prod_source_path "$path"; }
      }; then
        continue
      fi
      old_pair=$(scan_blob_counts "$old_mode" "$old_blob" "$old_path") || exit 1
      new_pair=$(scan_blob_counts "$new_mode" "$new_blob" "$path") || exit 1
      read -r ou oh <<< "$old_pair"
      read -r nu nh <<< "$new_pair"
      bu=$((bu + ou)); hu=$((hu + nu))
      bh=$((bh + oh)); hh=$((hh + nh))
    done < "$tw/raw.diff"
    printf '%d %d %d %d\n' "$bu" "$hu" "$bh" "$hh"
  )
  test_ratchet_status=$?
  set -e
  if (( test_ratchet_status != 0 )) || [[ ! "$test_ratchet_out" =~ ^[0-9]+[[:space:]]+[0-9]+[[:space:]]+[0-9]+[[:space:]]+[0-9]+$ ]]; then
    echo "error[step-internal]: failed to scan changed test files for unreachable!/heavy-harness ratchets" >&2
    exit 1
  fi
  read -r base_unreach head_unreach base_heavy head_heavy <<< "$test_ratchet_out"
  if (( head_unreach > base_unreach )); then
    printf 'error[test-unreachable]: test unreachable!() calls rose from %d to %d in changed test code\n' "$base_unreach" "$head_unreach"
    failed=1
  fi
  if (( head_heavy > base_heavy )); then
    test_layer_reasons=$(git log --format='%(trailers:key=TestLayer,valueonly,unfold)' "$base..HEAD")
    if ! grep -q '[^[:space:]]' <<< "$test_layer_reasons"; then
      printf 'error[test-heavy-harness]: heavy live-harness calls (tokio::runtime::Builder / zenoh::open / TcpListener::bind / UnixListener::bind / rcgen::) rose from %d to %d in changed test code\n' "$base_heavy" "$head_heavy"
      echo 'note: Source: AGENTS.md rule #7. Test pure state/protocol rules at sans-IO / App / ClusterSimulator, or justify live transport plumbing with trailer: TestLayer: <reason>'
      failed=1
    fi
  fi
fi

# 5. AST fitness non-regression ratchet on changed crates/**/src/**/*.rs.
if [ -f "$here/design/fitness.sh" ] && printf '%s\n' "$changed_files" | grep -Eq '^crates/[^/]+/src/.*\.rs$'; then
  base_fit=$(bash "$here/design/fitness.sh" "$merge_base" crates)
  head_fit=$(bash "$here/design/fitness.sh" HEAD crates)
  # Unbypassable signals: no `Design:` trailer can justify a rise.
  hard_signals='dyn-erasure raw-lock raw-tokio-spawn manual-remote-actor deref-polymorphism hand-rolled-jwk-json ticket-map-worker raw-behavior-impl in-actor-command-queue unsupervised-app-actor'
  for signal in $hard_signals; do
    if ! grep -q "^${signal}"$'\t''[0-9][0-9]*$' <<< "$base_fit" || ! grep -q "^${signal}"$'\t''[0-9][0-9]*$' <<< "$head_fit"; then
      echo "error[step-internal]: architecture/design/fitness.sh did not report hard signal '$signal' (failing closed)" >&2
      exit 1
    fi
  done
  # shellcheck disable=SC2016
  ratchet_awk='
    BEGIN { n = split(hard_signals, names, " "); for (i = 1; i <= n; i++) hard[names[i]] = 1 }
    NR == FNR { before[$1] = $2 + 0; next }
    (want_hard ? ($1 in hard) : !($1 in hard)) && ($2 + 0) > (before[$1] + 0) {
      printf "  %s: %d -> %d (+%d)\n", $1, before[$1] + 0, $2 + 0, ($2 - before[$1])
    }
  '
  hard_regressions=$(awk -F '\t' -v hard_signals="$hard_signals" -v want_hard=1 "$ratchet_awk" \
    <(printf '%s\n' "$base_fit") <(printf '%s\n' "$head_fit"))
  if [ -n "$hard_regressions" ]; then
    echo 'error[actor-purity-ratchet]: unbypassable actor-purity / OTP-supervision / anti-hand-rolling regressions detected in crates/ (zero Design: bypass):'
    echo "$hard_regressions"
    echo 'note: Source: AGENTS.md rules #4 & #10 (Zero Hand-Rolling & Canonical OTP Supervision / Zero-Ad-Hoc Actor Law).'
    echo '      Every actor must use one of the 5 canonical supervised Bombay OTP constructs:'
    echo '        1. supervised method actor: #[bombay::actor] / #[bombay::actor(remote)] + .supervise() / .restart_limit(..) (+ .expose())'
    echo '        2. supervised FIFO pool: .workers(n).supervise() (+ .backlog(..), .expose())'
    echo '        3. supervised keyed pool: .keyed_workers(n).supervise() + .retention(KeyRetentionPolicy::EvictIdleLru) (+ .expose_keyed())'
    echo '        4. bounded hosted entities: AggregateHosting::new(..).idle_passivate_after(..) + StoreFaultEscalation,'
    echo '           or VirtualActorsSpec::with_factory(policy, ..)'
    echo '        5. dynamic session/ceremony supervisor: App::dynamic_supervisor(DynamicSupervisorPolicy::standard())'
    echo '      .every(..) / .with_periodic(..) only for periodic timer actors, never request/reply RPC workers.'
    echo '      Never add a raw impl Behavior, a *Ticket-keyed / CallReply-valued map worker, an in-actor VecDeque<*Command>'
    echo '      queue, or an unsupervised .actor(..) / .actor_with(..) registration; use cesr::crypto::jwk / JOSE crates for JWKs.'
    echo '      Upstream first: if bombay-rs lacks a primitive, file an upstream-request in devrandom-labs/bombay and exit STEP blocked devrandom-labs/bombay#N.'
    failed=1
  fi
  regressions=$(awk -F '\t' -v hard_signals="$hard_signals" -v want_hard=0 "$ratchet_awk" \
    <(printf '%s\n' "$base_fit") <(printf '%s\n' "$head_fit"))
  if [ -n "$regressions" ]; then
    design_reasons=$(git log --format='%(trailers:key=Design,valueonly,unfold)' "$base..HEAD")
    if ! grep -q '[^[:space:]]' <<< "$design_reasons"; then
      echo "error[design-ratchet]: AST fitness regressions detected in crates/:"
      echo "$regressions"
      echo "note: Source: AGENTS.md rule #5. Eliminate the structural anti-pattern or justify with Design: <reason>"
      failed=1
    fi
  fi
fi

# 6. Cognitive complexity <= 15 (config guard + Clippy check on changed Rust/config).
complexity_threshold=
if [ -f clippy.toml ]; then
  complexity_threshold=$(awk '
    /^[[:space:]]*#/ { next }
    /^[[:space:]]*cognitive-complexity-threshold[[:space:]]*=/ {
      val = $0
      sub(/^[^=]*=[[:space:]]*/, "", val)
      sub(/[[:space:]]*(#.*)?$/, "", val)
      print val
      exit
    }' clippy.toml)
fi
if ! [[ "$complexity_threshold" =~ ^[0-9]+$ ]] || [ "$complexity_threshold" -lt 1 ] || [ "$complexity_threshold" -gt 15 ]; then
  echo "error[cognitive-complexity]: clippy.toml must set cognitive-complexity-threshold <= 15 (found: ${complexity_threshold:-missing})"
  failed=1
fi

extra_clippy_cfg=$(git ls-files | grep -E '(^|/)(\.?clippy\.toml)$' | grep -vx 'clippy\.toml' || true)
if [ -n "$extra_clippy_cfg" ]; then
  echo "error[cognitive-complexity]: unexpected Clippy config override(s): ${extra_clippy_cfg//$'\n'/ }"
  failed=1
fi

complexity_lint=$(awk '
  /^\[workspace\.lints\.clippy\][[:space:]]*(#.*)?$/ { in_section = 1; next }
  /^\[/ { in_section = 0; next }
  in_section && /^[[:space:]]*cognitive_complexity[[:space:]]*=/ {
    print
    exit
  }' Cargo.toml)
if ! awk '
  {
    sub(/[[:space:]]*#.*/, "")
    if ($0 ~ /=[[:space:]]*("forbid"|'\''forbid'\''|\{[^}]*level[[:space:]]*=[[:space:]]*("forbid"|'\''forbid'\'')[^}]*\})[[:space:]]*$/) ok = 1
  }
  END { exit (ok ? 0 : 1) }
' <<< "$complexity_lint"; then
  echo "error[cognitive-complexity]: Cargo.toml [workspace.lints.clippy] must set cognitive_complexity = \"forbid\""
  failed=1
fi

if printf '%s\n' "$changed_files" | grep -Eq '^(crates|tools)/.*\.rs$|^(crates|tools)/[^/]+/Cargo\.toml$|(^|/)(\.?clippy\.toml)$|^(Cargo\.toml|Cargo\.lock)$'; then
  if ! cargo clippy --locked --workspace --all-targets -- -F clippy::cognitive_complexity; then
    echo "error[cognitive-complexity]: cargo clippy failed (cognitive complexity <= 15 check)"
    failed=1
  fi
fi

# 7. Test oracle guard: require `Oracle: <reason>` when assertions are removed or changed.
oracle=$(bash "$here/quality/facts.sh" --oracle "$base" HEAD)
IFS=$'\t' read -r removed changed_assertions _ _ files <<< "${oracle%$'\t'*}"
unseen=${oracle##*$'\t'}
if [ -n "$unseen" ]; then
  echo "note: $unseen hold proptest or macro bodies that this check does not read"
fi
oracle_edits=$((removed + changed_assertions))
if [ "$oracle_edits" -gt 0 ]; then
  reasons=$(git log --format='%(trailers:key=Oracle,valueonly,unfold)' "$base..HEAD")
  reason=$(awk '/[^[:space:]]/ { print; exit }' <<< "$reasons")
  if [ -z "$reason" ]; then
    echo "error[oracle-stated]: test assertions in this branch: removed=$removed changed=$changed_assertions: $files"
    echo "note: Source: AGENTS.md, Lanes & Workflow: never weaken an existing test oracle."
    echo "      Fix: keep the assertions, or justify with a commit trailer: Oracle: <reason>"
    failed=1
  fi
fi

# 8. Selo v3.2 §3.1 14-crate dependency isolation when manifests, lockfile, or isolation script change.
if printf '%s\n' "$changed_files" | grep -Eq '^(Cargo\.toml|Cargo\.lock|crates/[^/]+/Cargo\.toml|architecture/layer-isolation\.sh)$'; then
  if ! bash "$here/layer-isolation.sh"; then
    failed=1
  fi
fi

[ "$failed" -eq 0 ] || exit 1
changed_rs=$(git diff --numstat -M "$base...HEAD" -- ':(glob)**/*.rs' | awk '{ t += $1 + $2 } END { print t + 0 }')
echo "step: ok ($changed_rs changed Rust lines, $added_src added production lines)"
if [ "$oracle_edits" -gt 0 ]; then
  echo "step: test assertions removed=$removed changed=$changed_assertions (Oracle: $reason)"
fi
