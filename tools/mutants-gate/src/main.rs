//! Verdict tool for the `selo-verify` and `selo-core` mutation-testing gate.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

use serde::Deserialize;

#[derive(Deserialize)]
struct MutationReport {
    outcomes: Vec<MutationOutcome>,
}

#[derive(Deserialize)]
struct MutationOutcome {
    summary: MutantOutcomeKind,
    scenario: MutationScenario,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
enum MutantOutcomeKind {
    Success,
    CaughtMutant,
    MissedMutant,
    Unviable,
    Timeout,
    Failure,
}

#[derive(Deserialize)]
enum MutationScenario {
    Baseline,
    Mutant(MutantDescriptor),
}

#[derive(Deserialize)]
struct MutantDescriptor {
    name: String,
    file: String,
    function: Option<MutantFunction>,
}

#[derive(Deserialize)]
struct MutantFunction {
    function_name: String,
}

#[derive(Deserialize)]
struct MutationBaseline {
    floors: BTreeMap<String, usize>,
    known_zero_viable: Vec<String>,
    #[serde(default)]
    equivalent_mutants: Vec<String>,
}

#[derive(Default)]
struct FunctionTally {
    total: usize,
    viable: usize,
    unviable: usize,
    missed: usize,
    timeout: usize,
}

fn function_key(file: &str, function: Option<&MutantFunction>) -> String {
    function.map_or_else(
        || format!("{file}::<module>"),
        |value| format!("{file}::{}", value.function_name),
    )
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, String> {
    let text = fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
    serde_json::from_str(&text).map_err(|error| format!("{}: {error}", path.display()))
}

fn tallies(
    report: &MutationReport,
    candidates: &[MutantDescriptor],
    equivalent_mutants: &[String],
) -> Result<BTreeMap<String, FunctionTally>, String> {
    let mut baselines = report
        .outcomes
        .iter()
        .filter(|outcome| matches!(outcome.scenario, MutationScenario::Baseline));
    let Some(baseline) = baselines.next() else {
        return Err("the unmutated baseline is missing".into());
    };
    if baselines.next().is_some() {
        return Err("the unmutated baseline appears more than once".into());
    }
    if baseline.summary != MutantOutcomeKind::Success {
        return Err("the unmutated baseline did not pass".into());
    }
    if candidates.is_empty() {
        return Err("no mutants were selected".into());
    }

    let mut expected = BTreeMap::new();
    for candidate in candidates {
        if expected
            .insert(
                candidate.name.as_str(),
                function_key(&candidate.file, candidate.function.as_ref()),
            )
            .is_some()
        {
            return Err(format!("duplicate candidate: {}", candidate.name));
        }
    }
    let reviewed: BTreeSet<_> = equivalent_mutants.iter().map(String::as_str).collect();
    if reviewed.len() != equivalent_mutants.len() {
        return Err("duplicate reviewed equivalent mutant".into());
    }
    for name in &reviewed {
        if !expected.contains_key(name) {
            return Err(format!("stale reviewed equivalent mutant: {name}"));
        }
    }

    let mut result = BTreeMap::<String, FunctionTally>::new();
    let mut observed = BTreeSet::new();
    for outcome in &report.outcomes {
        let MutationScenario::Mutant(mutant) = &outcome.scenario else {
            continue;
        };
        let name = mutant.name.as_str();
        let Some(expected_key) = expected.get(name) else {
            return Err(format!("unexpected mutant outcome: {name}"));
        };
        let mutant_key = function_key(&mutant.file, mutant.function.as_ref());
        if mutant_key != *expected_key {
            return Err(format!("candidate identity changed: {name}"));
        }
        if !observed.insert(name) {
            return Err(format!("duplicate mutant outcome: {name}"));
        }
        if reviewed.contains(name) && outcome.summary != MutantOutcomeKind::MissedMutant {
            return Err(format!("reviewed equivalent no longer missed: {name}"));
        }
        let tally = result.entry(mutant_key).or_default();
        tally.total += 1;
        match outcome.summary {
            MutantOutcomeKind::CaughtMutant => tally.viable += 1,
            MutantOutcomeKind::MissedMutant => {
                tally.viable += 1;
                if !reviewed.contains(name) {
                    tally.missed += 1;
                }
            }
            MutantOutcomeKind::Timeout => {
                tally.viable += 1;
                tally.timeout += 1;
            }
            MutantOutcomeKind::Unviable => tally.unviable += 1,
            MutantOutcomeKind::Success | MutantOutcomeKind::Failure => {
                return Err(format!(
                    "invalid mutant outcome {name}: {:?}",
                    outcome.summary
                ));
            }
        }
    }
    for name in expected.keys() {
        if !observed.contains(name) {
            return Err(format!("incomplete candidate results: missing {name}"));
        }
    }
    Ok(result)
}

fn emit_baseline(
    report: &MutationReport,
    candidates: &[MutantDescriptor],
    equivalent_mutants: &[String],
) -> Result<String, String> {
    let mut floors = BTreeMap::new();
    let mut known_zero_viable = Vec::new();
    for (key, tally) in tallies(report, candidates, equivalent_mutants)? {
        if tally.missed > 0 || tally.timeout > 0 {
            return Err(format!(
                "cannot seed baseline from survivor or timeout: {key}"
            ));
        }
        if tally.viable == 0 {
            if tally.unviable != tally.total {
                return Err(format!("non-unviable zero-viability outcome: {key}"));
            }
            known_zero_viable.push(key);
        } else {
            floors.insert(key, tally.viable);
        }
    }
    serde_json::to_string_pretty(&serde_json::json!({
        "floors": floors,
        "known_zero_viable": known_zero_viable,
        "equivalent_mutants": equivalent_mutants,
    }))
    .map_err(|error| error.to_string())
}

fn check(output: &Path, baseline_path: &Path) -> Result<(), String> {
    let report: MutationReport = read_json(&output.join("outcomes.json"))?;
    let candidates: Vec<MutantDescriptor> = read_json(&output.join("mutants.json"))?;
    let baseline: MutationBaseline = read_json(baseline_path)?;
    let tallies = tallies(&report, &candidates, &baseline.equivalent_mutants)?;
    let expected: BTreeSet<_> = candidates
        .iter()
        .map(|candidate| function_key(&candidate.file, candidate.function.as_ref()))
        .collect();
    let known_zero: BTreeSet<_> = baseline
        .known_zero_viable
        .iter()
        .map(String::as_str)
        .collect();
    let mut failures = Vec::new();
    if known_zero.len() != baseline.known_zero_viable.len() {
        failures.push("duplicate known-zero-viable entry".to_owned());
    }
    for (key, floor) in &baseline.floors {
        if *floor == 0 {
            failures.push(format!("invalid zero floor: {key}"));
        } else if !expected.contains(key) {
            failures.push(format!("stale floor: {key}"));
        }
    }
    for key in &known_zero {
        if !expected.contains(*key) {
            failures.push(format!("stale known-zero-viable entry: {key}"));
        }
        if baseline.floors.contains_key(*key) {
            failures.push(format!("conflicting baseline entries: {key}"));
        }
    }
    for (key, tally) in &tallies {
        record_tally_failures(key, tally, &baseline, &known_zero, &mut failures);
    }
    let viable: usize = tallies.values().map(|tally| tally.viable).sum();
    let total: usize = tallies.values().map(|tally| tally.total).sum();
    println!("mutation coverage: {viable} viable / {total} total");
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("\n"))
    }
}

fn record_tally_failures(
    key: &str,
    tally: &FunctionTally,
    baseline: &MutationBaseline,
    known_zero: &BTreeSet<&str>,
    failures: &mut Vec<String>,
) {
    if tally.missed > 0 {
        failures.push(format!("{key}: {} survivor(s)", tally.missed));
    }
    if tally.timeout > 0 {
        failures.push(format!("{key}: {} timeout(s)", tally.timeout));
    }
    if let Some(floor) = baseline.floors.get(key) {
        if tally.viable < *floor {
            failures.push(format!(
                "{key}: viability collapsed to {} below {floor}",
                tally.viable
            ));
        }
    } else if known_zero.contains(key) {
        if tally.viable > 0 || tally.unviable != tally.total {
            failures.push(format!(
                "{key}: known-zero-viable entry gained viable mutants"
            ));
        }
    } else {
        failures.push(format!("unaccounted: {key}"));
    }
}

fn run() -> Result<(), String> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    match args.as_slice() {
        [mode, output] if mode == "emit-baseline" => {
            let report = read_json(&Path::new(output).join("outcomes.json"))?;
            let candidates: Vec<MutantDescriptor> =
                read_json(&Path::new(output).join("mutants.json"))?;
            println!("{}", emit_baseline(&report, &candidates, &[])?);
            Ok(())
        }
        [mode, output, reviewed_baseline] if mode == "emit-baseline" => {
            let report = read_json(&Path::new(output).join("outcomes.json"))?;
            let candidates: Vec<MutantDescriptor> =
                read_json(&Path::new(output).join("mutants.json"))?;
            let reviewed: MutationBaseline = read_json(Path::new(reviewed_baseline))?;
            println!(
                "{}",
                emit_baseline(&report, &candidates, &reviewed.equivalent_mutants)?
            );
            Ok(())
        }
        [mode, output, baseline] if mode == "check" => {
            check(Path::new(output), Path::new(baseline))
        }
        _ => Err(
            "usage: mutants-gate <emit-baseline OUT [REVIEWED_BASELINE] | check OUT BASELINE>"
                .into(),
        ),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("mutants-gate FAIL: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::fs;
    use std::ops::Deref;
    use std::path::{Path, PathBuf};

    use super::{MutantDescriptor, MutationReport, check, emit_baseline, read_json};

    struct ScratchDir(PathBuf);

    impl Deref for ScratchDir {
        type Target = Path;

        fn deref(&self) -> &Self::Target {
            &self.0
        }
    }

    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn scratch(name: &str) -> Result<ScratchDir, Box<dyn Error>> {
        let path =
            std::env::temp_dir().join(format!("selo-mutants-gate-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path)?;
        Ok(ScratchDir(path))
    }

    fn assert_err_contains<T: std::fmt::Debug>(result: Result<T, String>, expected: &str) {
        assert!(
            result.is_err(),
            "expected error containing {expected:?}, got {result:?}"
        );
        if let Err(message) = result {
            assert!(
                message.contains(expected),
                "expected error containing {expected:?}, got {message:?}"
            );
        }
    }

    fn write_report(
        directory: &Path,
        baselines: &[&str],
        mutants: &[&str],
    ) -> Result<(), Box<dyn Error>> {
        let outcomes: Vec<_> = baselines
            .iter()
            .map(|summary| serde_json::json!({"summary": summary, "scenario": "Baseline"}))
            .chain(mutants.iter().map(|summary| {
                serde_json::json!({
                    "summary": summary,
                    "scenario": {"Mutant": {"name": "a.rs:f:replacement", "file": "a.rs", "function": {"function_name": "f"}}}
                })
            }))
            .collect();
        fs::write(
            directory.join("outcomes.json"),
            serde_json::json!({"outcomes": outcomes}).to_string(),
        )?;
        Ok(())
    }

    fn write_candidate_and_baseline(
        directory: &Path,
        floor: usize,
        known_zero: &[&str],
    ) -> Result<(), Box<dyn Error>> {
        fs::write(
            directory.join("mutants.json"),
            r#"[{"name":"a.rs:f:replacement","file":"a.rs","function":{"function_name":"f"}}]"#,
        )?;
        let floors = if floor == 0 {
            serde_json::json!({})
        } else {
            serde_json::json!({"a.rs::f": floor})
        };
        fs::write(
            directory.join("baseline.json"),
            serde_json::json!({
                "floors": floors,
                "known_zero_viable": known_zero
            })
            .to_string(),
        )?;
        Ok(())
    }

    #[test]
    fn clean_complete_run_passes_the_ratchet() -> Result<(), Box<dyn Error>> {
        let directory = scratch("clean")?;
        fs::write(
            directory.join("outcomes.json"),
            r#"{"outcomes":[
                {"summary":"Success","scenario":"Baseline"},
                {"summary":"CaughtMutant","scenario":{"Mutant":{"name":"a.rs:f:first","file":"a.rs","function":{"function_name":"f"}}}},
                {"summary":"Unviable","scenario":{"Mutant":{"name":"a.rs:f:second","file":"a.rs","function":{"function_name":"f"}}}}
            ]}"#,
        )?;
        fs::write(
            directory.join("mutants.json"),
            r#"[
                {"name":"a.rs:f:first","file":"a.rs","function":{"function_name":"f"}},
                {"name":"a.rs:f:second","file":"a.rs","function":{"function_name":"f"}}
            ]"#,
        )?;
        let baseline = directory.join("baseline.json");
        fs::write(
            &baseline,
            r#"{"floors":{"a.rs::f":1},"known_zero_viable":[]}"#,
        )?;

        check(&directory, &baseline)?;
        Ok(())
    }

    #[test]
    fn survivor_fails_even_when_viability_meets_the_floor() -> Result<(), Box<dyn Error>> {
        let directory = scratch("survivor")?;
        fs::write(
            directory.join("outcomes.json"),
            r#"{"outcomes":[
                {"summary":"Success","scenario":"Baseline"},
                {"summary":"MissedMutant","scenario":{"Mutant":{"name":"a.rs:f:replacement","file":"a.rs","function":{"function_name":"f"}}}}
            ]}"#,
        )?;
        fs::write(
            directory.join("mutants.json"),
            r#"[{"name":"a.rs:f:replacement","file":"a.rs","function":{"function_name":"f"}}]"#,
        )?;
        let baseline = directory.join("baseline.json");
        fs::write(
            &baseline,
            r#"{"floors":{"a.rs::f":1},"known_zero_viable":[]}"#,
        )?;

        assert_err_contains(check(&directory, &baseline), "survivor");
        Ok(())
    }

    #[test]
    fn reviewed_equivalence_applies_only_to_its_exact_surviving_candidate()
    -> Result<(), Box<dyn Error>> {
        let directory = scratch("reviewed-equivalence")?;
        write_report(&directory, &["Success"], &["MissedMutant"])?;
        write_candidate_and_baseline(&directory, 1, &[])?;
        let baseline_path = directory.join("baseline.json");
        fs::write(
            &baseline_path,
            r#"{"floors":{"a.rs::f":1},"known_zero_viable":[],"equivalent_mutants":["a.rs:f:replacement"]}"#,
        )?;
        check(&directory, &baseline_path)?;

        fs::write(
            &baseline_path,
            r#"{"floors":{"a.rs::f":1},"known_zero_viable":[],"equivalent_mutants":["a.rs:f:other"]}"#,
        )?;
        assert_err_contains(check(&directory, &baseline_path), "stale");

        fs::write(
            &baseline_path,
            r#"{"floors":{"a.rs::f":1},"known_zero_viable":[],"equivalent_mutants":["a.rs:f:replacement"]}"#,
        )?;
        write_report(&directory, &["Success"], &["CaughtMutant"])?;
        assert_err_contains(check(&directory, &baseline_path), "no longer missed");

        write_report(&directory, &["Success"], &["Timeout"])?;
        assert_err_contains(check(&directory, &baseline_path), "no longer missed");

        write_report(&directory, &["Success"], &["MissedMutant"])?;
        let report: MutationReport = read_json(&directory.join("outcomes.json"))?;
        let candidates: Vec<MutantDescriptor> = read_json(&directory.join("mutants.json"))?;
        let reviewed = vec!["a.rs:f:replacement".to_owned()];
        let emitted = emit_baseline(&report, &candidates, &reviewed)?;
        assert!(emitted.contains("a.rs:f:replacement"));
        assert_err_contains(emit_baseline(&report, &candidates, &[]), "survivor");

        assert_err_contains(
            emit_baseline(
                &report,
                &candidates,
                &[reviewed[0].clone(), reviewed[0].clone()],
            ),
            "duplicate",
        );

        fs::write(
            directory.join("mutants.json"),
            r#"[
                {"name":"a.rs:f:replacement","file":"a.rs","function":{"function_name":"f"}},
                {"name":"a.rs:f:other","file":"a.rs","function":{"function_name":"f"}}
            ]"#,
        )?;
        fs::write(
            directory.join("outcomes.json"),
            r#"{"outcomes":[
                {"summary":"Success","scenario":"Baseline"},
                {"summary":"MissedMutant","scenario":{"Mutant":{"name":"a.rs:f:replacement","file":"a.rs","function":{"function_name":"f"}}}},
                {"summary":"MissedMutant","scenario":{"Mutant":{"name":"a.rs:f:other","file":"a.rs","function":{"function_name":"f"}}}}
            ]}"#,
        )?;
        assert_err_contains(check(&directory, &baseline_path), "survivor");
        Ok(())
    }

    #[test]
    fn seeding_rejects_a_failed_unmutated_baseline() -> Result<(), Box<dyn Error>> {
        let report: MutationReport =
            serde_json::from_str(r#"{"outcomes":[{"summary":"Failure","scenario":"Baseline"}]}"#)?;
        assert_err_contains(emit_baseline(&report, &[], &[]), "did not pass");
        Ok(())
    }

    #[test]
    fn baseline_cardinality_and_every_mutant_summary_fail_closed() -> Result<(), Box<dyn Error>> {
        let directory = scratch("summary-matrix")?;
        let baseline_path = directory.join("baseline.json");
        write_candidate_and_baseline(&directory, 0, &["a.rs::f"])?;

        for baselines in [
            vec![],
            vec!["Success", "Success"],
            vec!["CaughtMutant"],
            vec!["MissedMutant"],
            vec!["Unviable"],
            vec!["Timeout"],
            vec!["Failure"],
        ] {
            write_report(&directory, &baselines, &["Unviable"])?;
            let verdict = check(&directory, &baseline_path);
            assert!(verdict.is_err(), "{baselines:?}");
        }

        for summary in [
            "Success",
            "CaughtMutant",
            "MissedMutant",
            "Timeout",
            "Failure",
        ] {
            write_report(&directory, &["Success"], &[summary])?;
            let verdict = check(&directory, &baseline_path);
            assert!(verdict.is_err(), "{summary}");
            let report: MutationReport = read_json(&directory.join("outcomes.json"))?;
            let candidates: Vec<MutantDescriptor> = read_json(&directory.join("mutants.json"))?;
            let seeded = emit_baseline(&report, &candidates, &[]);
            if summary == "CaughtMutant" {
                assert!(seeded.is_ok());
            } else {
                assert!(seeded.is_err(), "{summary}");
            }
        }
        write_report(&directory, &["Success"], &["Unviable"])?;
        check(&directory, &baseline_path)?;
        let report: MutationReport = read_json(&directory.join("outcomes.json"))?;
        let candidates: Vec<MutantDescriptor> = read_json(&directory.join("mutants.json"))?;
        let seeded = emit_baseline(&report, &candidates, &[]);
        assert!(seeded.is_ok());

        write_report(&directory, &["Success"], &["UnrecognizedStatus"])?;
        let verdict = check(&directory, &baseline_path);
        assert!(verdict.is_err());
        Ok(())
    }

    #[test]
    fn incomplete_results_and_stale_baseline_entries_fail_closed() -> Result<(), Box<dyn Error>> {
        let directory = scratch("candidate-inventory")?;
        let baseline_path = directory.join("baseline.json");
        write_candidate_and_baseline(&directory, 0, &["a.rs::f"])?;
        fs::write(
            directory.join("mutants.json"),
            r#"[
                {"name":"a.rs:f:replacement","file":"a.rs","function":{"function_name":"f"}},
                {"name":"a.rs:f:missing","file":"a.rs","function":{"function_name":"f"}}
            ]"#,
        )?;
        write_report(&directory, &["Success"], &["Unviable"])?;
        assert_err_contains(check(&directory, &baseline_path), "incomplete");
        let report: MutationReport = read_json(&directory.join("outcomes.json"))?;
        let candidates: Vec<MutantDescriptor> = read_json(&directory.join("mutants.json"))?;
        assert_err_contains(emit_baseline(&report, &candidates, &[]), "incomplete");

        write_report(&directory, &["Success"], &["Unviable", "Unviable"])?;
        assert_err_contains(check(&directory, &baseline_path), "duplicate");

        write_report(&directory, &["Success"], &["Unviable"])?;
        write_candidate_and_baseline(&directory, 0, &["stale.rs::f"])?;
        assert_err_contains(check(&directory, &baseline_path), "stale");

        write_candidate_and_baseline(&directory, 0, &["a.rs::f", "a.rs::f"])?;
        assert_err_contains(check(&directory, &baseline_path), "duplicate");

        write_candidate_and_baseline(&directory, 1, &[])?;
        assert_err_contains(check(&directory, &baseline_path), "viability collapsed");

        write_candidate_and_baseline(&directory, 1, &["a.rs::f"])?;
        assert_err_contains(check(&directory, &baseline_path), "conflicting");
        Ok(())
    }
}
