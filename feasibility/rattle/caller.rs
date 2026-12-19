//! Local Linux probe for the pinned upstream proof-enabled cat program.
//! Run in a private, empty working directory with a trusted build tree.
use std::fs::{self, File};
use std::io::{Read, Seek, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

fn main() {
    let dir = PathBuf::from(std::env::args_os().nth(1).expect("cat build directory"));
    let verified = fs::read(dir.join("cat.verdict")).unwrap();
    assert!(!verified.is_empty());
    let program = dir.join("cat");
    let checked = |image: &[u8]| image == verified;
    assert!(checked(&fs::read(&program).unwrap()));
    let mut swapped = verified.clone();
    swapped.push(0);
    assert!(!checked(&swapped), "substituted executable accepted");
    let command = || {
        let mut cmd = Command::new(&program);
        cmd.env_clear().arg("ignored").stderr(Stdio::piped());
        cmd
    };
    let mut elapsed = Vec::new();
    let mut file = File::create_new("input").unwrap();
    for size in [0, 1, 255, 4095, 4096, 4097, 8193] {
        let input: Vec<u8> = (0..size).map(|i| i as u8).collect();
        file.rewind().unwrap();
        file.set_len(0).unwrap();
        file.write_all(&input).unwrap();
        let start = Instant::now();
        let run = command()
            .stdin(File::open("input").unwrap())
            .output()
            .unwrap();
        elapsed.push(start.elapsed().as_micros());
        assert_eq!(run.status.code(), Some(0));
        assert!(run.stderr.is_empty());
        assert_eq!(run.stdout, input);
    }
    let full = command()
        .stdin(File::open("input").unwrap())
        .stdout(File::options().write(true).open("/dev/full").unwrap())
        .output()
        .unwrap();
    assert_eq!(full.status.code(), Some(1));
    assert!(full.stderr.is_empty());
    let mut child = command()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.as_mut().unwrap().write_all(b"ok").unwrap();
    let mut read = [0; 2];
    child
        .stdout
        .as_mut()
        .unwrap()
        .read_exact(&mut read)
        .unwrap();
    assert_eq!(&read, b"ok");
    // Keep the writer open after the handshake so that cat waits for more input.
    std::thread::sleep(Duration::from_millis(100));
    assert!(child.try_wait().unwrap().is_none());
    child.kill().unwrap();
    assert!(!child.wait().unwrap().success());
    elapsed.sort();
    println!(
        "PASS seven binary replays, write failure and stalled input cancellation, median {} us",
        elapsed[3]
    );
}
