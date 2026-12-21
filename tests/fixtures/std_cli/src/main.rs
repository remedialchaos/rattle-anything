//! Frozen M28 std-only Rust CLI pilot: multi-module CLI with stdin/stdout/stderr,
//! flag parsing, pure algorithmic core, exit codes, and optional `--out FILE` state persistence.
mod core_algo;

use std::env;
use std::fs;
use std::io::{self, Read, Write};

fn parse_u8(s: &str) -> Option<u8> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 3 {
        return None;
    }
    let mut val: u16 = 0;
    let mut i: usize = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b < b'0' || b > b'9' {
            return None;
        }
        val = val * 10 + ((b - b'0') as u16);
        i += 1;
    }
    if val > 255 { None } else { Some(val as u8) }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut mode_count = false;
    let mut cap: u8 = 100;
    let mut out_file: Option<String> = None;

    let mut i: usize = 1;
    while i < args.len() {
        if args[i] == "--count" {
            mode_count = true;
            i += 1;
        } else if args[i] == "--cap" {
            if i + 1 >= args.len() {
                let _ = io::stderr().write_all(b"error: missing value for --cap\n");
                std::process::exit(2);
            }
            match parse_u8(&args[i + 1]) {
                Some(v) => cap = v,
                None => {
                    let _ = io::stderr().write_all(b"error: invalid --cap value\n");
                    std::process::exit(2);
                }
            }
            i += 2;
        } else if args[i] == "--out" {
            if i + 1 >= args.len() {
                let _ = io::stderr().write_all(b"error: missing value for --out\n");
                std::process::exit(2);
            }
            out_file = Some(args[i + 1].clone());
            i += 2;
        } else {
            let _ = io::stderr().write_all(b"error: unknown argument\n");
            std::process::exit(2);
        }
    }

    let mut input = Vec::new();
    if io::stdin().take(65537).read_to_end(&mut input).is_err() {
        let _ = io::stderr().write_all(b"error: stdin read failed\n");
        std::process::exit(1);
    }
    if input.len() > 65536 {
        let _ = io::stderr().write_all(b"error: input exceeds 65536 bytes\n");
        std::process::exit(2);
    }

    let payload = if mode_count {
        let n = core_algo::count_above(input.as_slice(), cap);
        let mut s = n.to_string();
        s.push('\n');
        s.into_bytes()
    } else {
        core_algo::clamp_bytes(input.as_slice(), cap)
    };

    if let Some(path) = out_file {
        if fs::write(&path, payload.as_slice()).is_err() {
            let _ = io::stderr().write_all(b"error: failed to write output file\n");
            std::process::exit(1);
        }
    } else if io::stdout().write_all(payload.as_slice()).is_err() {
        std::process::exit(1);
    }
}
