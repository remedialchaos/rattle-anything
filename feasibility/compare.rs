use std::{env, fs};

fn check(label: &str, raw: &[u8]) -> Result<(), String> {
    let mut rows = raw.split_inclusive(|&b| b == b'\n');
    for x in 0..=255 {
        let expected = x.min(100);
        let row = rows
            .next()
            .ok_or_else(|| format!("{label}: missing input {x}"))?;
        if row != format!("{x},{expected}\n").as_bytes() {
            let text = String::from_utf8_lossy(row);
            if let Some(value) = text
                .strip_prefix(&format!("{x},"))
                .and_then(|s| s.strip_suffix('\n'))
                && let Ok(n) = value.parse::<u8>()
                && n.to_string() == value
            {
                return Err(format!("{label}: input {x}, expected {expected}, got {n}"));
            }
            return Err(format!(
                "{label}: expected row {x},{expected} with LF, got {text:?}"
            ));
        }
    }
    if rows.next().is_some() {
        return Err(format!("{label}: extra data after input 255"));
    }
    Ok(())
}

fn main() -> Result<(), String> {
    let args: Vec<_> = env::args_os().collect();
    let [_, reference, candidate] = args.as_slice() else {
        return Err("usage: compare REFERENCE CANDIDATE".into());
    };
    let read = |path: &std::ffi::OsStr| fs::read(path).map_err(|e| format!("{path:?}: {e}"));
    let baseline = read(reference)?;
    let observed = read(candidate)?;
    check("reference", &baseline)?;
    if observed != baseline {
        check("candidate", &observed)?;
        return Err("raw records differ".into());
    }
    println!("256/256 records match (behavior only)");
    Ok(())
}
