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
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
repo_root=$(git rev-parse --show-toplevel)
cd -- "$repo_root"

if ! git rev-parse --verify --quiet "$base^{commit}" > /dev/null; then
  echo "step: base $base not found; skipped"
  exit 0
fi

changed_files=$(git diff --no-renames --name-only "$base...HEAD")
merge_base=$(git merge-base "$base" HEAD)
failed=0

# 1. Rule files and code change in separate steps.
mixed=$(printf '%s\n' "$changed_files" | awk '
  /^(AGENTS\.md|CLAUDE\.md|\.agents\/|\.claude\/|\.githooks\/|architecture\/)/ { rules = 1 }
  /^(crates|tools|fuzz)\// { code = 1 }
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

# 3b. Run Selo AST rules (`architecture/sgconfig.yml`, including `no-actor-escape`)
#     when Rust source or AST rules change.
if printf '%s\n' "$changed_files" | grep -Eq '^(crates|tools|fuzz)/.*\.rs$|^architecture/(sgconfig\.yml|rules/.*\.yml)$'; then
  if ! ast-grep scan --config "$here/sgconfig.yml" --error crates tools fuzz; then
    echo "error[ast-rules]: ast-grep architecture rules failed"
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

# 5. AST fitness non-regression ratchet on changed crates/**/src/**/*.rs.
if [ -f "$here/design/fitness.sh" ] && printf '%s\n' "$changed_files" | grep -Eq '^crates/[^/]+/src/.*\.rs$'; then
  base_fit=$(bash "$here/design/fitness.sh" "$merge_base" crates)
  head_fit=$(bash "$here/design/fitness.sh" HEAD crates)
  hard_regressions=$(awk -F '\t' '
    NR == FNR { before[$1] = $2 + 0; next }
    ($1 == "dyn-erasure" || $1 == "raw-lock" || $1 == "raw-tokio-spawn" || $1 == "manual-remote-actor" || $1 == "deref-polymorphism") && ($2 + 0) > (before[$1] + 0) {
      printf "  %s: %d -> %d (+%d)\n", $1, before[$1] + 0, $2 + 0, ($2 - before[$1])
    }
  ' <(printf '%s\n' "$base_fit") <(printf '%s\n' "$head_fit"))
  if [ -n "$hard_regressions" ]; then
    echo "error[actor-purity-ratchet]: unbypassable actor-purity regressions detected in crates/ (zero Design: bypass):"
    echo "$hard_regressions"
    echo "note: Source: AGENTS.md rule #10 (Pure Bombay Actor Law & Zero Escape)."
    echo "      Fix: use pure Bombay actors/entities/pools/Service interpreters. If bombay-rs lacks a primitive,"
    echo "           file an upstream-request in devrandom-labs/bombay and exit STEP blocked devrandom-labs/bombay#N."
    failed=1
  fi
  regressions=$(awk -F '\t' '
    NR == FNR { before[$1] = $2 + 0; next }
    !($1 == "dyn-erasure" || $1 == "raw-lock" || $1 == "raw-tokio-spawn" || $1 == "manual-remote-actor" || $1 == "deref-polymorphism") && ($2 + 0) > (before[$1] + 0) {
      printf "  %s: %d -> %d (+%d)\n", $1, before[$1] + 0, $2 + 0, ($2 - before[$1])
    }
  ' <(printf '%s\n' "$base_fit") <(printf '%s\n' "$head_fit"))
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

# 8. HLD §3.1 crate dependency isolation when manifests or lockfile change.
check_forbidden() {
  local crate=$1 pattern=$2
  shift 2
  local tree
  if ! tree=$(cargo tree --locked -p "$crate" --edges normal,build --target all "$@"); then
    echo "error[layer-isolation]: cargo tree failed for $crate ($*)"
    failed=1
    return 0
  fi
  if printf '%s\n' "$tree" | grep -Eq "$pattern"; then
    echo "error[layer-isolation]: HLD §3.1 crate isolation violated for $crate ($*)"
    printf '%s\n' "$tree" | grep -E "$pattern"
    failed=1
  fi
}

if printf '%s\n' "$changed_files" | grep -Eq '^(Cargo\.toml|Cargo\.lock|crates/[^/]+/Cargo\.toml)$'; then
  verify_core_banned='(^|[[:space:]])(mnesis|tokio|bombay|zenoh|axum|fjall|sqlx|jsonschema)([-_][a-z0-9_-]+)? v'
  bombay_banned='(^|[[:space:]])(axum|fjall|mnesis[-_]postgres|sqlx)([-_][a-z0-9_-]+)? v'
  node_banned='(^|[[:space:]])axum([-_][a-z0-9_-]+)? v'

  check_forbidden selo-verify "$verify_core_banned" --no-default-features
  check_forbidden selo-verify "$verify_core_banned"
  check_forbidden selo-verify "$verify_core_banned" --all-features
  check_forbidden selo-core "$verify_core_banned" --no-default-features
  check_forbidden selo-core "$verify_core_banned"
  check_forbidden selo-core "$verify_core_banned" --all-features
  check_forbidden selo-bombay "$bombay_banned"
  check_forbidden selo-bombay "$bombay_banned" --all-features
  check_forbidden selo-node "$node_banned"
  check_forbidden selo-node "$node_banned" --all-features
fi

[ "$failed" -eq 0 ] || exit 1
changed_rs=$(git diff --numstat -M "$base...HEAD" -- ':(glob)**/*.rs' | awk '{ t += $1 + $2 } END { print t + 0 }')
added_prod=$(git diff --numstat -M "$base...HEAD" -- ':(glob)crates/*/src/**/*.rs' | awk '{ t += $1 } END { print t + 0 }')
echo "step: ok ($changed_rs changed Rust lines, $added_prod added production lines)"
if [ "$oracle_edits" -gt 0 ]; then
  echo "step: test assertions removed=$removed changed=$changed_assertions (Oracle: $reason)"
fi
