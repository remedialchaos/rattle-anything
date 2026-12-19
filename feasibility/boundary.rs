//! Rust-only process and state protocol. Not a Rattle ABI or proof.
use std::{env, fs, io::Read, process::ExitCode, time::Duration};

fn main() -> ExitCode {
    let args: Vec<_> = env::args().skip(1).collect();
    match args.as_slice() {
        [op] if op == "wait" => std::thread::sleep(Duration::from_secs(5)),
        [op] if op == "read" => match fs::read_to_string("state") {
            Ok(s) if s.starts_with("v1:") => print!("{}", &s[3..]),
            _ => return ExitCode::from(65),
        },
        [op] if op == "write" => {
            let mut data = String::new();
            std::io::stdin()
                .take(1024)
                .read_to_string(&mut data)
                .unwrap();
            fs::write("state", format!("v1:{data}")).unwrap();
        }
        [op] if op == "batch" => {
            let mut data = Vec::new();
            std::io::stdin().take(256).read_to_end(&mut data).unwrap();
            for x in data {
                println!("{x},{}", x.min(100));
            }
        }
        _ => {
            eprintln!("unknown operation");
            return ExitCode::from(64);
        }
    }
    ExitCode::SUCCESS
}
