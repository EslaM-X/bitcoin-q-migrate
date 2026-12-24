//! CLI conformance verifier for Q-Migrate MSE-1, QMR v2 and lifecycle vectors.

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use qmverify::conformance::{check_documents, default_paths, load_json};

fn parse_args() -> Result<(PathBuf, PathBuf), String> {
    let (mut vectors, mut negative) = default_paths();
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--vectors" => {
                vectors = PathBuf::from(
                    args.next()
                        .ok_or_else(|| "--vectors requires a path".to_string())?,
                );
            }
            "--negative" => {
                negative = PathBuf::from(
                    args.next()
                        .ok_or_else(|| "--negative requires a path".to_string())?,
                );
            }
            "--help" | "-h" => {
                println!("Usage: qmverify [--vectors <vectors.json>] [--negative <negative.json>]");
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
    }
    Ok((vectors, negative))
}

fn main() -> ExitCode {
    let (vectors_path, negative_path) = match parse_args() {
        Ok(paths) => paths,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return ExitCode::FAILURE;
        }
    };

    let vectors = match load_json(&vectors_path) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return ExitCode::FAILURE;
        }
    };
    let negative = match load_json(&negative_path) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return ExitCode::FAILURE;
        }
    };

    let report = match check_documents(&vectors, &negative) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("ERROR: {e}");
            return ExitCode::FAILURE;
        }
    };

    println!("Q-Migrate Rust conformance verifier (zero dependencies)");
    for line in &report.lines {
        println!("{line}");
    }
    if report.ok() {
        println!(
            "PASS: all {} checks passed (vectors.json + negative.json)",
            report.lines.len()
        );
        ExitCode::SUCCESS
    } else {
        println!(
            "FAIL: {} of {} checks failed",
            report.failures.len(),
            report.lines.len()
        );
        for f in &report.failures {
            println!("  - {f}");
        }
        ExitCode::FAILURE
    }
}
