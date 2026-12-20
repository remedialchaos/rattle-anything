//! Fixed-width snapshot comparisons. Never resolve a program from a package or PATH.
use super::hash;
use std::{
    fs::File,
    io::{Read, Write},
    os::fd::AsRawFd,
    process::{Command, Stdio},
};

const WIDTH: usize = 64;
// Frozen M11 full-record comparator (different: #[total], 64-byte slice equality
// and termination). Do not take a replacement pin from the inspected package,
// CLI, environment, or a mutable local proof report.
pub(crate) const VERDICT: &str = "f417feb516b7b0877a7590ce0ce5a883e9be6779d1e57d6e1e5da497ba4df921";

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Engine {
    Rust,
    Shadow,
    Rattle,
}

impl Engine {
    pub(super) fn select(engine: Option<&str>) -> Result<Self, String> {
        match engine {
            Some("rust") => Ok(Self::Rust),
            None | Some("rattle") => Ok(Self::Rattle),
            Some("shadow") => Ok(Self::Shadow),
            Some(other) => Err(format!("unknown comparison engine: {other}")),
        }
    }

    pub(super) fn compare(self, pairs: &[(&str, &str)]) -> Result<Vec<bool>, String> {
        let reference = || {
            pairs
                .iter()
                .map(|(old, new)| old != new)
                .collect::<Vec<_>>()
        };
        if self == Self::Rust {
            return Ok(reference());
        }
        let mut input = Vec::new();
        for &(old, new) in pairs {
            if new.len() != WIDTH {
                return Err("unexpected current digest width".into());
            }
            if old.len() == WIDTH {
                input.extend_from_slice(old.as_bytes());
                input.extend_from_slice(new.as_bytes());
            }
        }
        let answers = invoke(&input)
            .map_err(|e| format!("Rattle comparison: {e}. Retry with --engine rust"))?;
        let mut bytes = answers.into_iter();
        // Only 64-byte pairs occupy wire slots. A different length implies inequality.
        let result: Vec<_> = pairs
            .iter()
            .map(|(old, _)| old.len() != WIDTH || bytes.next() == Some(1))
            .collect();
        if self == Self::Shadow {
            let rust = reference();
            if let Some(index) = rust.iter().zip(&result).position(|(a, b)| a != b) {
                return Err(format!("shadow mismatch at comparison {index}"));
            }
            return Ok(rust);
        }
        Ok(result)
    }
}

fn invoke(input: &[u8]) -> std::io::Result<Vec<u8>> {
    use std::io::Error;
    let path = std::env::current_exe()?.with_file_name("rattle-difference");
    if !path.symlink_metadata()?.file_type().is_file() {
        return Err(Error::other("expected a regular comparator image"));
    }
    let mut image = File::open(path)?;
    let mut bytes = Vec::new();
    image.read_to_end(&mut bytes)?;
    if hash(&bytes) != VERDICT {
        return Err(Error::other("wrong comparator image"));
    }
    // Linux: execute the open, measured inode rather than resolving the name again.
    let mut child = Command::new(format!("/proc/self/fd/{}", image.as_raw_fd()))
        .env_clear()
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    // The pinned worker consumes all input before emitting a bounded response.
    let sent = child.stdin.take().unwrap().write_all(input);
    let out = child.wait_with_output()?;
    sent?;
    if !out.status.success()
        || !out.stderr.is_empty()
        || out.stdout.len() != input.len() / (2 * WIDTH)
        || out.stdout.iter().any(|&answer| answer > 1)
    {
        return Err(Error::other("invalid comparator response"));
    }
    Ok(out.stdout)
}

#[cfg(test)]
mod tests {
    use super::{Engine, VERDICT};

    #[test]
    fn engine_defaults_to_rattle_with_explicit_rust_rollback() {
        assert_eq!(VERDICT.len(), 64);
        assert_eq!(Engine::select(None), Ok(Engine::Rattle));
        assert_eq!(Engine::select(Some("rattle")), Ok(Engine::Rattle));
        assert_eq!(Engine::select(Some("shadow")), Ok(Engine::Shadow));
        assert_eq!(Engine::select(Some("rust")), Ok(Engine::Rust));
        assert!(Engine::select(Some("invalid")).is_err());
    }
}
