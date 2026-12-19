use std::collections::BTreeMap;
use std::env;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::{fs::PermissionsExt, process::CommandExt};
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

fn drain(mut pipe: impl Read + Send + 'static) -> mpsc::Receiver<io::Result<Vec<u8>>> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut bytes = Vec::new();
        let result = pipe.read_to_end(&mut bytes).map(|_| bytes);
        let _ = tx.send(result);
    });
    rx
}

struct Outcome {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    status: i32,
}

fn run(cmd: &mut Command, input: &Path) -> io::Result<Outcome> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut child = cmd
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(File::open(input)?)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    // Drain both pipes concurrently, including when one fills before the other.
    let stdout = drain(child.stdout.take().unwrap());
    let stderr = drain(child.stderr.take().unwrap());
    let timeout = || io::Error::new(io::ErrorKind::TimedOut, "timeout");
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status
                .code()
                .ok_or_else(|| io::Error::other(format!("exit: {status}")))?;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            child.wait()?;
            return Err(timeout());
        }
        thread::sleep(Duration::from_millis(1));
    };
    let receive = |rx: mpsc::Receiver<io::Result<Vec<u8>>>| {
        rx.recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .map_err(|_| timeout())?
    };
    Ok(Outcome {
        stdout: receive(stdout)?,
        stderr: receive(stderr)?,
        status,
    })
}

fn files(dir: &Path) -> io::Result<BTreeMap<OsString, (u32, Vec<u8>)>> {
    let mut result = BTreeMap::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let meta = entry.metadata()?;
        if !meta.is_file() {
            return Err(io::Error::other("files: non-regular entry"));
        }
        result.insert(
            entry.file_name(),
            (meta.permissions().mode(), fs::read(entry.path())?),
        );
    }
    Ok(result)
}

fn compare() -> io::Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.len() < 3 || args[..3].iter().any(|p| !Path::new(p).is_absolute()) {
        return Err(io::Error::other(
            "usage: runner REFERENCE CANDIDATE CASE_ROOT [ARGS...] (absolute paths)",
        ));
    }
    let root = Path::new(&args[2]);
    let input = root.join("stdin");
    let original = root.join("original");
    let candidate = root.join("candidate");
    let expected = run(
        Command::new(&args[0])
            .arg0("uniq")
            .current_dir(&original)
            .args(&args[3..]),
        &input,
    )
    .map_err(|e| io::Error::other(format!("reference: {e}")))?;
    fs::write(root.join("stdout"), &expected.stdout)?;
    fs::write(root.join("stderr"), &expected.stderr)?;
    fs::write(root.join("status"), expected.status.to_string())?;

    let actual = run(
        Command::new("/usr/bin/bwrap")
            .args([
                "--unshare-all",
                "--new-session",
                "--die-with-parent",
                "--ro-bind",
            ])
            .arg(&args[1])
            .args(["/uniq", "--bind"])
            .arg(&candidate)
            .args(["/data", "--chdir", "/data", "--argv0", "uniq", "/uniq"])
            .args(&args[3..]),
        &input,
    )
    .map_err(|e| io::Error::other(format!("candidate: {e}")))?;
    if expected.stdout != actual.stdout {
        return Err(io::Error::other("stdout"));
    }
    if expected.stderr != actual.stderr {
        return Err(io::Error::other("stderr"));
    }
    if expected.status != actual.status {
        return Err(io::Error::other("exit"));
    }
    if files(&original)? != files(&candidate)? {
        return Err(io::Error::other("files"));
    }
    Ok(())
}

fn main() -> ExitCode {
    match compare() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("mismatch: {e}");
            ExitCode::FAILURE
        }
    }
}
