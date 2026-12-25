#!/usr/bin/env bash
# Anti-Test-Gaming Enforcement Gate (Zero-Gaming Constitution G1, G4, G5, G6, G7).
#
# Modes:
#   HARNESS_ROLE=red   -> Role A (Red-Team Breaker): write-jailed strictly to test/fuzz paths.
#   HARNESS_ROLE=blue  -> Role B (Blue-Team Fixer): write-jailed strictly to non-test production
#                         Rust paths (`crates/*/src/**`), rejecting any edit inside `tests/**`,
#                         `fuzz/**`, `.cargo/**`, `architecture/**`, OR any edit/deletion/disabling/
#                         commenting-out of inline `#[cfg(test)]` or `#[cfg(kani)]` modules &
#                         attributes (checked via BOTH diff-hunk overlap and AST span conservation)!
#   HARNESS_ROLE=check -> Always-on static anti-gaming scan (invoked by `architecture/step.sh` & CI):
#                         rejects `#[mutants::skip]`, non-test `ast-grep-ignore`, `.cargo/mutants.toml`
#                         or `.cargo/mutants-baseline.json` edits without `Oracle:`,
#                         `no-cfg-test-in-prod`, `no-unbounded-channel`, and `ProptestConfig`
#                         below the per-file floor (multi-line, tree-sitter literal/comment-stripped,
#                         including inside `proptest! { ... }`, `Config::with_cases(...)`,
#                         `.cases = ...`, struct field shorthand, and renamed imports).
set -euo pipefail
export GIT_PAGER=cat

MODE="${HARNESS_ROLE:-check}"
BASE="${STEP_BASE:-origin/main}"
ROOT="$(git rev-parse --show-toplevel)"
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
cd -- "$ROOT"

WORK_DIR="$(mktemp -d)"
cleanup() {
  rm -rf -- "$WORK_DIR"
}
trap cleanup EXIT

if ! git rev-parse --verify --quiet "$BASE^{commit}" > /dev/null; then
  echo "error[verify-antigame]: base revision '$BASE' could not be resolved (failing closed)" >&2
  exit 1
fi

# Combine committed branch diff (`$BASE...HEAD`) with staged + unstaged working-tree edits so
# uncommitted changes cannot bypass Red/Blue jails (`B3`).
CHANGED="$(
  {
    git diff --no-renames --name-only "$BASE...HEAD"
    git diff --no-renames --name-only "$BASE"
    git ls-files --others --exclude-standard
  } | awk 'NF' | LC_ALL=C sort -u
)"

cat <<'EOF' > "$WORK_DIR/blue-sgconfig.yml"
ruleDirs:
  - rules
EOF
mkdir -p "$WORK_DIR/rules"
cat <<'EOF' > "$WORK_DIR/rules/blue-test-spans.yml"
id: blue-test-or-kani-attribute
language: Rust
rule:
  kind: attribute_item
  has:
    kind: identifier
    regex: '^(r#)?(test|kani|proof)$'
    stopBy: end
---
id: blue-test-or-kani-mod
language: Rust
utils:
  test-or-kani-mod:
    any:
      - kind: mod_item
      - kind: extern_crate_declaration
    follows:
      kind: attribute_item
      has:
        kind: identifier
        regex: '^(r#)?(test|kani)$'
        stopBy: end
      stopBy:
        not:
          any:
            - {kind: attribute_item}
            - {kind: line_comment}
            - {kind: block_comment}
rule:
  any:
    - matches: test-or-kani-mod
    # Any outer attribute attached to a `#[cfg(test)]` / `#[cfg(kani)]` module — including
    # a disabling `#[cfg(any())]` inserted above `#[cfg(test)]` — is part of the protected span!
    - all:
        - kind: attribute_item
        - precedes:
            matches: test-or-kani-mod
            stopBy:
              not:
                any:
                  - {kind: attribute_item}
                  - {kind: line_comment}
                  - {kind: block_comment}
---
id: blue-enclosing-mod-ancestry
language: Rust
utils:
  protected-test-mod:
    any:
      - kind: mod_item
      - kind: extern_crate_declaration
    follows:
      kind: attribute_item
      has:
        kind: identifier
        regex: '^(r#)?(test|kani)$'
        stopBy: end
      stopBy:
        not:
          any:
            - {kind: attribute_item}
            - {kind: line_comment}
            - {kind: block_comment}
  enclosing-item:
    any:
      - {kind: mod_item}
      - {kind: function_item}
      - {kind: const_item}
      - {kind: static_item}
      - {kind: impl_item}
      - {kind: trait_item}
      - {kind: macro_invocation}
    has:
      matches: protected-test-mod
      stopBy: end
rule:
  any:
    # Crate-level inner attributes (`#![cfg(any())]`) in files with inline tests.
    - kind: inner_attribute_item
      inside: {kind: source_file}
    # Any `#[path = "..."]` module redirection attribute in touched production files.
    - kind: attribute_item
      has:
        kind: identifier
        regex: '^(r#)?path$'
        stopBy: end
    # The header name/identifier or item kind of ANY enclosing item (`mod`, `fn`, `const`,
    # `static`, `impl`, `trait`, `macro_invocation`) wrapping a protected test/kani module!
    - kind: identifier
      inside:
        matches: enclosing-item
        field: name
    - all:
        - any:
            - {kind: const_item}
            - {kind: static_item}
            - {kind: impl_item}
            - {kind: macro_invocation}
        - matches: enclosing-item
    # Outer attributes (`#[cfg(any())]`) attached to any enclosing item.
    - kind: attribute_item
      precedes:
        matches: enclosing-item
        stopBy:
          not:
            any:
              - {kind: attribute_item}
              - {kind: line_comment}
              - {kind: block_comment}
    # Inner attributes (`#![cfg(any())]`) inside any enclosing item body.
    - kind: inner_attribute_item
      inside:
        matches: enclosing-item
        stopBy: end
EOF

jq -n --arg dir "$HERE/design" '{ruleDirs: [$dir]}' > "$WORK_DIR/design-sgconfig.yml"

extract_blue_spans_json() {
  local target_file="$1" label="$2" status=0
  if [[ ! -f "$target_file" ]]; then
    printf '[]\n'
    return 0
  fi
  ast-grep scan --config "$WORK_DIR/blue-sgconfig.yml" --json=stream -- \
    "$target_file" > "$WORK_DIR/spans.jsonl" 2>/dev/null || status=$?
  if (( status > 1 )); then
    echo "error[blue-jail-violation]: failed to parse inline test/kani modules in $label" >&2
    exit 1
  fi
  jq -cs 'sort_by(.range.byteOffset.start, .range.byteOffset.end, .ruleId) | map({rule: .ruleId, text: .text})' "$WORK_DIR/spans.jsonl"
}

check_hunks_overlap_test_mods() {
  local target_file="$1" hunks_text="$2" label="$3" status=0
  [[ -n "$hunks_text" ]] || return 0
  ast-grep scan --config "$WORK_DIR/blue-sgconfig.yml" --json=stream -- \
    "$target_file" > "$WORK_DIR/test_mods.jsonl" 2>/dev/null || status=$?
  if (( status > 1 )); then
    echo "error[blue-jail-violation]: failed to parse inline test/kani modules in $label" >&2
    exit 1
  fi
  printf '%s\n' "$hunks_text" > "$WORK_DIR/hunks.txt"
  local overlap
  overlap="$(jq -rs --rawfile hunks "$WORK_DIR/hunks.txt" '
    ($hunks | rtrimstr("\n") | split("\n") | map(select(. != "") | split(" ") | map(tonumber))) as $hs
    | map([.range.start.line + 1, .range.end.line + 1])
    | map(select(. as $m | any($hs[]; .[0] <= $m[1] and .[1] >= $m[0])))
    | length
  ' "$WORK_DIR/test_mods.jsonl")"
  if (( overlap > 0 )); then
    echo "error[blue-jail-violation]: Blue-Team Fixer touched inline #[cfg(test)] / #[cfg(kani)] code in $label" >&2
    exit 1
  fi
}

# 1. Role A (Red-Team) vs Role B (Blue-Team) hard write-jails (G1, B2, B3).
#    `crates/store-conformance/**` and `tools/test-support/**` are oracle/harness crates:
#    Red-Team may author laws/harnesses there, while Blue-Team may NEVER touch them!
if [[ "$MODE" == "red" ]]; then
  bad_red="$(printf '%s\n' "$CHANGED" | grep -Ev '^($|tests/|crates/[^/]+/tests/|crates/store-conformance/|tools/test-support/|fuzz/|sim-campaigns/)' || true)"
  if [[ -n "$bad_red" ]]; then
    echo "error[red-jail-violation]: Red-Team Breaker touched non-test paths:" >&2
    printf '  %s\n' $bad_red >&2
    exit 1
  fi
elif [[ "$MODE" == "blue" ]]; then
  bad_blue="$(printf '%s\n' "$CHANGED" | grep -Ev '^($|crates/[^/]+/src/.*\.rs$|packages/[^/]+/src/|apps/[^/]+/src/|proofs/(Generated|Solution)/)' || true)"
  bad_test_file="$(printf '%s\n' "$CHANGED" | grep -E '^crates/store-conformance/|(^|/)(tests|fuzz|benches)/|(^|/)(test|tests)\.rs$' || true)"
  if [[ -n "$bad_blue" || -n "$bad_test_file" ]]; then
    echo "error[blue-jail-violation]: Blue-Team Fixer touched test, oracle, or config paths:" >&2
    [[ -n "$bad_blue" ]] && printf '  %s\n' $bad_blue >&2
    [[ -n "$bad_test_file" ]] && printf '  %s\n' $bad_test_file >&2
    exit 1
  fi

  # Check BOTH hunk overlap AND exact AST span conservation across `$BASE:$path` and `$path`,
  # catching deletions, attribute mutations, `#[cfg(any())]` insertions, AND `/* ... */`
  # comment-out wrappers whose delimiters land outside the old module lines!
  while IFS= read -r path; do
    [[ -n "$path" && "$path" =~ ^crates/[^/]+/src/.*\.rs$ ]] || continue

    rm -f -- "$WORK_DIR/old_source.rs"
    if git cat-file -e "$BASE:$path" 2>/dev/null; then
      git cat-file blob "$BASE:$path" > "$WORK_DIR/old_source.rs"
    fi

    old_spans="$(extract_blue_spans_json "$WORK_DIR/old_source.rs" "$BASE:$path")"
    new_spans="$(extract_blue_spans_json "$path" "$path")"
    if [[ "$old_spans" != "$new_spans" ]]; then
      echo "error[blue-jail-violation]: Blue-Team Fixer altered, deleted, added, or commented out inline #[cfg(test)]/#[cfg(kani)] items in $path" >&2
      exit 1
    fi

    if [[ -f "$WORK_DIR/old_source.rs" && -f "$path" ]]; then
      old_hunks="$(git diff --no-color -U0 "$BASE" -- "$path" | awk '
        /^@@ -[0-9]/ {
          fields = split(substr($2, 2), r, ",")
          cnt = (fields == 1) ? 1 : r[2]
          if (cnt == 0) print r[1], r[1]
          else print r[1], r[1] + cnt - 1
        }')"
      check_hunks_overlap_test_mods "$WORK_DIR/old_source.rs" "$old_hunks" "$BASE:$path"
    fi

    if [[ -f "$path" ]]; then
      new_hunks="$(git diff --no-color -U0 "$BASE" -- "$path" | awk '
        /^@@ -[0-9]/ {
          fields = split(substr($3, 2), r, ",")
          cnt = (fields == 1) ? 1 : r[2]
          if (cnt == 0) print r[1], r[1]
          else print r[1], r[1] + cnt - 1
        }')"
      check_hunks_overlap_test_mods "$path" "$new_hunks" "$path"
    fi
  done <<< "$CHANGED"
elif [[ "$MODE" != "check" ]]; then
  echo "error[verify-antigame]: unknown HARNESS_ROLE='$MODE' (expected red, blue, or check)" >&2
  exit 2
fi

# 2. Ban `#[mutants::skip]` and unauthorized `.cargo/mutants.toml` / `.cargo/mutants-baseline.json` edits (G4, M4).
if git --no-pager grep -nE 'mutants[[:space:]]*::[[:space:]]*skip' -- 'crates/' 'tools/'; then
  echo "error[mutants-skip-banned]: #[mutants::skip] is strictly forbidden (Zero-Gaming Lock G4)" >&2
  exit 1
fi

if printf '%s\n' "$CHANGED" | grep -qxE '\.cargo/(mutants\.toml|mutants-baseline\.json)'; then
  uncommitted_mutants="$(
    {
      git diff --name-only -- .cargo/mutants.toml .cargo/mutants-baseline.json
      git diff --cached --name-only -- .cargo/mutants.toml .cargo/mutants-baseline.json
    } | awk 'NF'
  )"
  oracle_reasons="$(git log --format='%(trailers:key=Oracle,valueonly,unfold)' "$BASE..HEAD")"
  if [[ -n "$uncommitted_mutants" ]] || ! grep -q '[^[:space:]]' <<< "$oracle_reasons"; then
    echo "error[mutants-config-locked]: .cargo/mutants.toml or .cargo/mutants-baseline.json changed without a committed Oracle: <reason> trailer (G4)" >&2
    exit 1
  fi
fi

if [[ "$MODE" == "check" ]] && printf '%s\n' "$CHANGED" | grep -qxE 'tools/test-support/src/.*\.rs'; then
  uncommitted_support="$(
    {
      git diff --name-only -- tools/test-support/src
      git diff --cached --name-only -- tools/test-support/src
    } | awk 'NF'
  )"
  oracle_reasons="$(git log --format='%(trailers:key=Oracle,valueonly,unfold)' "$BASE..HEAD")"
  if [[ -n "$uncommitted_support" ]] || ! grep -q '[^[:space:]]' <<< "$oracle_reasons"; then
    echo "error[test-support-locked]: tools/test-support/src changed without a committed Oracle: <reason> trailer" >&2
    exit 1
  fi
fi

# 3. Ban `ast-grep-ignore` in non-test production source under `crates/*/src/**`.
while IFS= read -r src_file; do
  [[ -n "$src_file" && -f "$src_file" ]] || continue
  [[ "$src_file" =~ (^|/)(tests|benches)/ || "$src_file" =~ (^|/)(test|tests)\.rs$ ]] && continue
  if grep -qF 'ast-grep-ignore' "$src_file"; then
    cp "$src_file" "$WORK_DIR/candidate.rs"
    ast-grep scan --config "$WORK_DIR/design-sgconfig.yml" --filter '^test-module$' --update-all -- \
      "$WORK_DIR/candidate.rs" >/dev/null 2>&1 || true
    if grep -nF 'ast-grep-ignore' "$WORK_DIR/candidate.rs" >&2; then
      echo "error[ast-grep-ignore-banned]: ast-grep-ignore is forbidden in production source: $src_file" >&2
      exit 1
    fi
  fi
done < <(git ls-files 'crates/*/src/**/*.rs' 'crates/*/src/*.rs')

# 4. Run anti-gaming AST rules (`G6`, `canon.md` §6).
if ! ast-grep scan --rule "$HERE/rules/no-cfg-test-in-prod.yml" --error crates; then
  echo "error[no-cfg-test-in-prod]: production test/kani/miri cfg branching detected" >&2
  exit 1
fi
if ! ast-grep scan --rule "$HERE/rules/no-unbounded-channel.yml" --error crates; then
  echo "error[no-unbounded-channel]: unbounded channel detected" >&2
  exit 1
fi

# 5. Tree-sitter literal/comment-stripped, multi-line `ProptestConfig` `cases >= floor` scan (`G5`, `B1`),
#    inspecting inside `proptest! { ... }` macro bodies as well as normal Rust items.
#    Enforces `256` cases everywhere except the 4 audited slow KDF / Mnesis aggregate suites,
#    each pinned to its exact audited minimum so none can silently drop to 1 case.
proptest_min_cases_for() {
  case "$1" in
    crates/core/tests/recovery.rs) echo 4 ;;
    crates/core/tests/relay_crypto.rs) echo 24 ;;
    crates/actors/tests/bada_directory.rs) echo 48 ;;
    crates/core/tests/property_invariants.rs) echo 64 ;;
    *) echo 256 ;;
  esac
}

# Blank every Rust comment (`//...`, `/*...*/`) and the interior of every char/string/raw-string
# literal (`'"'`, `'\"'`, `"..."`, `r#"..."#`, `b"..."`) using `tree-sitter-rust` byte offsets,
# preserving all newlines so line numbers remain 1-to-1 with the original source.
strip_rust_comments_and_literals() {
  local input="$1" status=0
  ast-grep run --lang rust \
    --kind ':is(line_comment, block_comment, string_literal, raw_string_literal, char_literal)' \
    --json=stream -- "$input" > "$WORK_DIR/tokens.jsonl" 2>/dev/null || status=$?
  if (( status > 1 )); then
    echo "error[weak-proptest-cases]: failed to tokenize Rust file $input" >&2
    exit 1
  fi
  jq -r '
    if (.text | startswith("//") or startswith("/*")) then
      "\(.range.byteOffset.start)\t\(.range.byteOffset.end)\tcomment"
    else
      "\(.range.byteOffset.start)\t\(.range.byteOffset.end)\tliteral"
    end
  ' "$WORK_DIR/tokens.jsonl" | sort -k1,1n -k2,2n > "$WORK_DIR/token_spans.tsv"

  if [[ ! -s "$WORK_DIR/token_spans.tsv" ]]; then
    cat -- "$input"
    return 0
  fi

  LC_ALL=C awk '
    BEGIN { RS = "\0"; ORS = "" }
    NR == FNR {
      n = split($0, lines, "\n")
      for (i = 1; i <= n; i++) {
        if (lines[i] == "") continue
        split(lines[i], parts, "\t")
        starts[++count] = parts[1] + 1
        ends[count] = parts[2]
        kinds[count] = parts[3]
      }
      next
    }
    { full = (FNR == 1 ? "" : full) $0 RT }
    END {
      pos = 1
      for (i = 1; i <= count; i++) {
        s = starts[i]
        e = ends[i]
        k = kinds[i]
        if (k == "literal") {
          s = s + 1
          e = e - 1
        }
        if (e < s || e < pos) continue
        if (s < pos) s = pos
        if (s > pos) printf "%s", substr(full, pos, s - pos)
        seg = substr(full, s, e - s + 1)
        gsub(/[^\n]/, " ", seg)
        printf "%s", seg
        pos = e + 1
      }
      if (pos <= length(full)) printf "%s", substr(full, pos)
    }
  ' "$WORK_DIR/token_spans.tsv" "$input"
}

scan_proptest_file() {
  local rs_file="$1" min_cases="$2"
  strip_rust_comments_and_literals "$rs_file" > "$WORK_DIR/stripped.rs"
  LC_ALL=C awk -v file="$rs_file" -v floor="$min_cases" '
    BEGIN { RS = "\0"; bad = 0 }
    function line_of(idx,    prefix) {
      prefix = substr(full, 1, idx - 1)
      return 1 + gsub(/\n/, "\n", prefix)
    }
    function blank_non_newline(s) {
      gsub(/[^\n]/, " ", s)
      return s
    }
    function find_balanced(str, open_idx, open_ch, close_ch,    i, n, depth, ch) {
      n = length(str)
      depth = 0
      for (i = open_idx; i <= n; i++) {
        ch = substr(str, i, 1)
        if (ch == open_ch) depth++
        else if (ch == close_ch) {
          depth--
          if (depth == 0) return i
        }
      }
      return n
    }
    function check_expr(raw_expr, line_no, kind,    expr, val) {
      expr = raw_expr
      gsub(/^[[:space:]]+|[[:space:]]+$/, "", expr)
      if (expr !~ /^[0-9][0-9_]*$/) {
        printf "error[weak-proptest-cases]: %s:%d sets %s to non-literal '\''%s'\'' (must be integer literal >= %d, G5)\n", file, line_no, kind, expr, floor > "/dev/stderr"
        bad = 1
        return
      }
      gsub(/_/, "", expr)
      val = expr + 0
      if (val < (floor + 0)) {
        printf "error[weak-proptest-cases]: %s:%d sets %s = %d < %d (G5)\n", file, line_no, kind, val, floor > "/dev/stderr"
        bad = 1
      }
    }
    {
      full = (FNR == 1 ? "" : full) $0 RT
    }
    END {
      # 1. Blank ONLY balanced `cfg_attr(miri, ...)` spans across lines so non-Miri
      #    configs on the same or adjacent lines remain visible.
      pos = 1
      while (match(substr(full, pos), /(^|[^A-Za-z0-9_])cfg_attr[[:space:]]*\([[:space:]]*miri([^A-Za-z0-9_]|$)/)) {
        m_start = pos + RSTART - 1
        m_str = substr(full, m_start, RLENGTH)
        paren_rel = index(m_str, "(")
        open_idx = m_start + paren_rel - 1
        close_idx = find_balanced(full, open_idx, "(", ")")
        mid = blank_non_newline(substr(full, m_start, close_idx - m_start + 1))
        full = substr(full, 1, m_start - 1) mid substr(full, close_idx + 1)
        pos = close_idx + 1
      }

      # 2. Reject import/type aliases of `ProptestConfig` or `test_runner::Config`.
      if (match(full, /(^|[^A-Za-z0-9_])ProptestConfig[[:space:]]+as[[:space:]]+[A-Za-z0-9_]+/) ||
          match(full, /test_runner[[:space:]]*::[[:space:]]*Config[[:space:]]+as[[:space:]]+[A-Za-z0-9_]+/) ||
          match(full, /test_runner[[:space:]]*::[[:space:]]*\{[^}]*(^|[{,[:space:]])Config[[:space:]]+as[[:space:]]+[A-Za-z0-9_]+/) ||
          match(full, /(^|[^A-Za-z0-9_])type[[:space:]]+[A-Za-z0-9_]+[[:space:]]*=[^;]*(ProptestConfig|test_runner[[:space:]]*::[[:space:]]*Config)/)) {
        printf "error[weak-proptest-cases]: %s:%d aliases ProptestConfig/Config (use canonical type name with literal >= %d, G5)\n", file, line_of(RSTART), floor > "/dev/stderr"
        bad = 1
      }

      # 3. Multi-line `with_cases(...)` with balanced parentheses.
      pos = 1
      while (match(substr(full, pos), /(^|[^A-Za-z0-9_])with_cases[[:space:]]*\(/)) {
        m_start = pos + RSTART - 1
        open_idx = m_start + RLENGTH - 1
        close_idx = find_balanced(full, open_idx, "(", ")")
        arg = substr(full, open_idx + 1, close_idx - open_idx - 1)
        check_expr(arg, line_of(open_idx), "with_cases")
        pos = close_idx + 1
      }

      # 4. Multi-line `.cases = ...` field assignment (excluding `.cases == ...`).
      pos = 1
      while (match(substr(full, pos), /\.[[:space:]]*cases[[:space:]]*=([^=]|$)/)) {
        m_start = pos + RSTART - 1
        eq_rel = index(substr(full, m_start, RLENGTH), "=")
        val_start = m_start + eq_rel
        tail = substr(full, val_start)
        if (match(tail, /[;,}]/)) {
          arg = substr(tail, 1, RSTART - 1)
          pos = val_start + RSTART
        } else {
          arg = tail
          pos = length(full) + 1
        }
        check_expr(arg, line_of(m_start), ".cases")
      }

      # 5. Multi-line `(ProptestConfig|Config) { ... }` struct literal, catching both
      #    `cases: EXPR` and struct field shorthand `{ cases, .. }` / `{ ..., cases }`.
      pos = 1
      while (match(substr(full, pos), /(^|[^A-Za-z0-9_])(ProptestConfig|Config)[[:space:]]*\{/)) {
        m_start = pos + RSTART - 1
        open_idx = m_start + RLENGTH - 1
        close_idx = find_balanced(full, open_idx, "{", "}")
        body = substr(full, open_idx + 1, close_idx - open_idx - 1)
        body_line = line_of(open_idx)
        if (match(body, /(^|[,[:space:]])cases[[:space:]]*:/)) {
          colon_end = RSTART + RLENGTH
          val_tail = substr(body, colon_end)
          if (match(val_tail, /,/)) {
            arg = substr(val_tail, 1, RSTART - 1)
          } else {
            arg = val_tail
          }
          check_expr(arg, body_line, "ProptestConfig.cases")
        } else if (match(body, /(^|[,[:space:]])cases([[:space:]]*,|[[:space:]]*$)/)) {
          printf "error[weak-proptest-cases]: %s:%d uses struct field shorthand '\''cases'\'' in ProptestConfig (must be cases: <literal >= %d>, G5)\n", file, body_line, floor > "/dev/stderr"
          bad = 1
        }
        pos = close_idx + 1
      }

      exit (bad ? 1 : 0)
    }
  ' "$WORK_DIR/stripped.rs"
}

if git --no-pager grep -nF 'PROPTEST_CASES' -- 'crates/' 'fuzz/'; then
  echo "error[weak-proptest-cases]: PROPTEST_CASES environment override in test/fuzz source is forbidden (G5)" >&2
  exit 1
fi

weak_proptest_hits=0
while IFS= read -r rs_file; do
  [[ -n "$rs_file" && -f "$rs_file" ]] || continue
  if ! grep -qE 'cases|ProptestConfig|Config' "$rs_file"; then
    continue
  fi
  min_cases="$(proptest_min_cases_for "$rs_file")"
  if ! scan_proptest_file "$rs_file" "$min_cases"; then
    weak_proptest_hits=1
  fi
done < <(git ls-files 'crates/**/*.rs' 'fuzz/**/*.rs')

if (( weak_proptest_hits != 0 )); then
  exit 1
fi
