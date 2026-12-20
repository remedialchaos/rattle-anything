//! Fixed-width switch-budget classification. Never resolve a program from a package or PATH.
use super::{difference::Engine, hash};
use std::{
    fs::File,
    io::{Read, Write},
    os::fd::AsRawFd,
    process::{Command, Stdio},
};

const RECORD_WIDTH: usize = 24;
// Frozen M8/M11 proved budget classifier (classify_budget + read_u64_le: #[total]).
pub(crate) const VERDICT: &str = "4e28422bf6e55ecb71a27c2825bf976fff87e9b247ff042d281240b067c133ad";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Verdict {
    Missing,
    Within,
    Exceeded,
}

fn reference_one(cost_ns: u64, calls_per_second: u64, budget_ns_per_second: u64) -> Verdict {
    if cost_ns == 0 || calls_per_second == 0 {
        Verdict::Missing
    } else if u128::from(cost_ns) * u128::from(calls_per_second) <= u128::from(budget_ns_per_second)
    {
        Verdict::Within
    } else {
        Verdict::Exceeded
    }
}

pub(super) fn classify(engine: Engine, rows: &[(u64, u64, u64)]) -> Result<Vec<Verdict>, String> {
    let reference = || {
        rows.iter()
            .map(|&(cost, calls, limit)| reference_one(cost, calls, limit))
            .collect::<Vec<_>>()
    };
    if rows.is_empty() || engine == Engine::Rust {
        return Ok(reference());
    }
    let mut input = Vec::with_capacity(rows.len() * RECORD_WIDTH);
    for &(cost, calls, limit) in rows {
        input.extend_from_slice(&cost.to_le_bytes());
        input.extend_from_slice(&calls.to_le_bytes());
        input.extend_from_slice(&limit.to_le_bytes());
    }
    let answers =
        invoke(&input).map_err(|e| format!("Rattle budget: {e}. Retry with --engine rust"))?;
    let mut result = Vec::with_capacity(rows.len());
    for byte in answers {
        result.push(match byte {
            0 => Verdict::Missing,
            1 => Verdict::Within,
            2 => Verdict::Exceeded,
            _ => {
                return Err("Rattle budget: invalid verdict byte. Retry with --engine rust".into());
            }
        });
    }
    if engine == Engine::Shadow {
        let rust = reference();
        if let Some(index) = rust.iter().zip(&result).position(|(a, b)| a != b) {
            return Err(format!("shadow budget mismatch at row {index}"));
        }
        return Ok(rust);
    }
    Ok(result)
}

fn invoke(input: &[u8]) -> std::io::Result<Vec<u8>> {
    use std::io::Error;
    let path = std::env::current_exe()?.with_file_name("rattle-budget");
    if !path.symlink_metadata()?.file_type().is_file() {
        return Err(Error::other("expected a regular budget image"));
    }
    let mut image = File::open(path)?;
    let mut bytes = Vec::new();
    image.read_to_end(&mut bytes)?;
    if hash(&bytes) != VERDICT {
        return Err(Error::other("wrong budget image"));
    }
    let mut child = Command::new(format!("/proc/self/fd/{}", image.as_raw_fd()))
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let sent = child.stdin.take().unwrap().write_all(input);
    let out = child.wait_with_output()?;
    sent?;
    if !out.status.success()
        || !out.stderr.is_empty()
        || out.stdout.len() != input.len() / RECORD_WIDTH
        || out.stdout.iter().any(|&answer| answer > 2)
    {
        return Err(Error::other("invalid budget response"));
    }
    Ok(out.stdout)
}

#[cfg(test)]
mod tests {
    use super::{VERDICT, Verdict, classify};
    use crate::analysis::difference::Engine;

    #[test]
    fn rust_reference_handles_boundaries_without_overflow() {
        assert_eq!(VERDICT.len(), 64);
        let rows = [
            (0, 10, 100),
            (10, 0, 100),
            (100, 5, 500),
            (100, 5, 499),
            (u64::MAX, 1, u64::MAX),
            (u64::MAX, 2, u64::MAX),
            (u64::MAX, u64::MAX, u64::MAX),
        ];
        assert_eq!(
            classify(Engine::Rust, &rows).unwrap(),
            vec![
                Verdict::Missing,
                Verdict::Missing,
                Verdict::Within,
                Verdict::Exceeded,
                Verdict::Within,
                Verdict::Exceeded,
                Verdict::Exceeded,
            ]
        );
    }
}
