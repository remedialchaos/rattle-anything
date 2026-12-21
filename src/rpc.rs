//! M23 persistent stdio framed worker (`rattle-anything/rpc-v1`), verified Rust client shim,
//! `--engine rust|shadow|rattle` rollback runtime, paired benchmarks, and negative probes.
use crate::scaffold::wire_v2::check_crate_name;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

pub const RPC_V1_SCHEMA: &str = "rattle-anything/rpc-v1";
pub const RPC_MAGIC: &[u8; 4] = b"RPC1";
pub const MAX_RPC_FRAME: usize = 4096;
pub const EP_CLAMP_PERCENT: u8 = 0;
pub const EP_ACCUMULATE: u8 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RpcEngine {
    Rust,
    Shadow,
    Rattle,
}

impl RpcEngine {
    fn parse(s: &str) -> Result<Self, String> {
        match s {
            "rust" => Ok(Self::Rust),
            "shadow" => Ok(Self::Shadow),
            "rattle" => Ok(Self::Rattle),
            other => Err(format!(
                "invalid --engine `{other}` (expected rust|shadow|rattle)"
            )),
        }
    }
}

/// Authoritative Rust reference for the two reviewed pure endpoints with explicit state.
pub fn ref_clamp_percent(x: u8) -> u8 {
    x.min(100)
}

pub fn ref_accumulate(state: u32, delta: u16) -> (u32, u32) {
    let next = if state <= 1_000_000_000 {
        state + u32::from(delta)
    } else {
        state
    };
    (next, state)
}

fn verify_image_sha256(path: &Path, expected_hex: &str) -> Result<(PathBuf, fs::File), String> {
    let abs = std::path::absolute(path).map_err(|e| format!("{}: {e}", path.display()))?;
    // O_NOFOLLOW (0x20000 on Linux x86_64) prevents symlink following on open
    const O_NOFOLLOW: i32 = 0x20000;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(&abs)
        .map_err(|e| {
            format!(
                "cannot open worker image (symlink or missing refused): {}: {e}",
                abs.display()
            )
        })?;
    let meta = file
        .metadata()
        .map_err(|e| format!("{}: {e}", abs.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "worker image must be a regular file: {}",
            abs.display()
        ));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)
        .map_err(|e| format!("{}: {e}", abs.display()))?;
    let actual = format!("{:x}", Sha256::digest(&bytes));
    if actual != expected_hex {
        return Err(format!(
            "worker image SHA-256 mismatch (tampered image refused): expected {expected_hex}, got {actual}"
        ));
    }
    Ok((abs, file))
}

fn encode_req(req_id: u64, endpoint: u8, payload: &[u8]) -> Result<Vec<u8>, String> {
    let flen = 4 + 8 + 1 + payload.len();
    if flen > MAX_RPC_FRAME {
        return Err("request frame exceeds MAX_RPC_FRAME".into());
    }
    let mut buf = Vec::with_capacity(4 + flen);
    buf.extend_from_slice(&(flen as u32).to_le_bytes());
    buf.extend_from_slice(RPC_MAGIC);
    buf.extend_from_slice(&req_id.to_le_bytes());
    buf.push(endpoint);
    buf.extend_from_slice(payload);
    Ok(buf)
}

pub struct PersistentWorker {
    child: Child,
    stdin: ChildStdin,
    rx: mpsc::Receiver<Result<Vec<u8>, String>>,
    poisoned: bool,
    pub pid: u32,
}

impl PersistentWorker {
    pub fn spawn(worker_path: &Path, expected_sha256: &str) -> Result<Self, String> {
        let (abs, _pinned_fd) = verify_image_sha256(worker_path, expected_sha256)?;
        let mut child = Command::new(&abs)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("failed to spawn worker: {e}"))?;
        let pid = child.id();
        let stdin = child.stdin.take().ok_or("missing worker stdin")?;
        let mut stdout = child.stdout.take().ok_or("missing worker stdout")?;
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            loop {
                let mut len_buf = [0u8; 4];
                if let Err(e) = stdout.read_exact(&mut len_buf) {
                    let _ = tx.send(Err(format!("worker EOF/read error: {e}")));
                    break;
                }
                let flen = u32::from_le_bytes(len_buf) as usize;
                if !(13..=MAX_RPC_FRAME).contains(&flen) {
                    let _ = tx.send(Err(format!("invalid response frame length {flen}")));
                    break;
                }
                let mut frame = vec![0u8; flen];
                if let Err(e) = stdout.read_exact(&mut frame) {
                    let _ = tx.send(Err(format!("truncated response frame: {e}")));
                    break;
                }
                if tx.send(Ok(frame)).is_err() {
                    break;
                }
            }
        });
        Ok(Self {
            child,
            stdin,
            rx,
            poisoned: false,
            pid,
        })
    }

    pub fn call_raw(&mut self, frame: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
        if self.poisoned {
            return Err("worker is poisoned after prior error/timeout".into());
        }
        if let Err(e) = self
            .stdin
            .write_all(frame)
            .and_then(|()| self.stdin.flush())
        {
            self.poisoned = true;
            return Err(format!("worker write error: {e}"));
        }
        match self.rx.recv_timeout(timeout) {
            Ok(Ok(reply)) => Ok(reply),
            Ok(Err(e)) => {
                self.poisoned = true;
                Err(e)
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                self.poisoned = true;
                let _ = self.child.kill();
                let _ = self.child.wait();
                Err("worker call timed out".into())
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                self.poisoned = true;
                Err("worker reader disconnected".into())
            }
        }
    }

    pub fn call(
        &mut self,
        req_id: u64,
        endpoint: u8,
        payload: &[u8],
        timeout: Duration,
    ) -> Result<(u8, Vec<u8>), String> {
        let frame = encode_req(req_id, endpoint, payload)?;
        let reply = self.call_raw(&frame, timeout)?;
        if reply.len() < 13 || &reply[0..4] != RPC_MAGIC {
            return Err("invalid response magic or length".into());
        }
        let got_id = u64::from_le_bytes(reply[4..12].try_into().unwrap());
        if got_id != req_id {
            return Err(format!(
                "response request ID mismatch (stale/wrong frame): expected {req_id}, got {got_id}"
            ));
        }
        let status = reply[12];
        Ok((status, reply[13..].to_vec()))
    }
}

impl Drop for PersistentWorker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Emit a proof-enabled Rattle `rattle_binary` implementing `rattle-anything/rpc-v1`.
pub fn emit_rattle_worker(dir: &Path, crate_name: &str) -> Result<(), String> {
    check_crate_name(crate_name)?;
    let pkg = dir.join(crate_name);
    fs::create_dir_all(pkg.join("src")).map_err(|e| e.to_string())?;
    fs::create_dir_all(pkg.join("specs")).map_err(|e| e.to_string())?;
    fs::create_dir_all(pkg.join("proofs")).map_err(|e| e.to_string())?;
    fs::write(dir.join(".bazelversion"), "9.3.1\n").map_err(|e| e.to_string())?;
    fs::write(dir.join("MODULE.bazel"), "bazel_dep(name = \"rattle\")\n")
        .map_err(|e| e.to_string())?;
    fs::write(
        pkg.join("BUILD.bazel"),
        format!(
            "load(\"@rattle//bazel:rules.bzl\", \"rattle_binary\")\n\n\
             rattle_binary(\n\
                 name = \"{crate_name}\",\n\
                 proved = True,\n\
                 deps = [\"@rattle//library/std\"],\n\
             )\n"
        ),
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        pkg.join("specs/Lib.antt"),
        "from Prim.Native.Nat use ℕ\n\
         from native.Bool use ltb\n\
         from std.Bool use cond\n\n\
         abbrev pub cap : ℕ → ℕ\n\
         cap x = cond (ltb 100 x) 100 x\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        pkg.join("proofs/Lib.antt"),
        "pub from Rattle.core.specs.Lemmas.Auto use auto as default_tactic\n",
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        pkg.join("src/main.rt"),
        r#"use std::io;

#[total]
pub fn clamp_percent(x: u8) -> u8
    ensures capped { result ≡ specs.cap x }
{
    if x > 100 { 100 } else { x }
}

#[total]
pub fn accumulate(state: u32, delta: u16) -> (u32, u32)
    ensures monotonic { result.0 ≥ state × result.1 ≡ state }
{
    if state <= 1000000000 {
        (state + (delta as u32), state)
    } else {
        (state, state)
    }
}

#[total]
fn read_u16_le(b0: u8, b1: u8) -> u16 {
    (b0 as u16) | ((b1 as u16) << 8)
}

#[total]
fn read_u32_le(b0: u8, b1: u8, b2: u8, b3: u8) -> u32 {
    (b0 as u32) | ((b1 as u32) << 8) | ((b2 as u32) << 16) | ((b3 as u32) << 24)
}

#[total]
fn write_u32_le(v: u32) -> [u8; 4] {
    [
        (v % 256) as u8,
        ((v >> 8) % 256) as u8,
        ((v >> 16) % 256) as u8,
        ((v >> 24) % 256) as u8,
    ]
}

#[unconfined]
fn read_exact_fd0(buf: &mut [u8]) -> u8 {
    let total = buf.len();
    let mut got: usize = 0;
    while got < total {
        match io::read(0, &mut buf[got..total]) {
            Ok(n) => {
                if n == 0 {
                    return if got == 0 { 1 } else { 2 };
                }
                if n > total - got {
                    return 2;
                }
                got = got + n;
            }
            Err(_) => return 2,
        }
    }
    0
}

#[unconfined]
fn main() -> u8 {
    let mut len_buf = [0u8; 4];
    let mut frame = [0u8; 4096];
    let mut out = [0u8; 32];
    loop {
        let rc = read_exact_fd0(&mut len_buf);
        if rc == 1 {
            return 0;
        }
        if rc != 0 {
            return 2;
        }
        let flen = read_u32_le(len_buf[0], len_buf[1], len_buf[2], len_buf[3]) as usize;
        if flen < 13 || flen > 4096 {
            return 2;
        }
        if read_exact_fd0(&mut frame[0..flen]) != 0 {
            return 2;
        }
        // Magic "RPC1" = [82, 80, 67, 49]
        if frame[0] != 82 || frame[1] != 80 || frame[2] != 67 || frame[3] != 49 {
            return 2;
        }
        let ep = frame[12];
        if ep == 0 {
            if flen != 14 {
                return 2;
            }
            let ans = clamp_percent(frame[13]);
            let rlen = write_u32_le(14);
            out[0] = rlen[0]; out[1] = rlen[1]; out[2] = rlen[2]; out[3] = rlen[3];
            let mut i: usize = 0;
            while i < 12 {
                out[4 + i] = frame[i];
                i += 1;
            }
            out[16] = 0;
            out[17] = ans;
            if io::write_all(1, &out[0..18]).is_err() {
                return 1;
            }
        } else if ep == 1 {
            if flen != 19 {
                return 2;
            }
            let st = read_u32_le(frame[13], frame[14], frame[15], frame[16]);
            let delta = read_u16_le(frame[17], frame[18]);
            let (next_st, prev_st) = accumulate(st, delta);
            let rlen = write_u32_le(21);
            let nb = write_u32_le(next_st);
            let pb = write_u32_le(prev_st);
            out[0] = rlen[0]; out[1] = rlen[1]; out[2] = rlen[2]; out[3] = rlen[3];
            let mut i: usize = 0;
            while i < 12 {
                out[4 + i] = frame[i];
                i += 1;
            }
            out[16] = 0;
            out[17] = nb[0]; out[18] = nb[1]; out[19] = nb[2]; out[20] = nb[3];
            out[21] = pb[0]; out[22] = pb[1]; out[23] = pb[2]; out[24] = pb[3];
            if io::write_all(1, &out[0..25]).is_err() {
                return 1;
            }
        } else {
            return 2;
        }
    }
}
"#,
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

#[derive(Serialize)]
struct RpcRunReport {
    schema: &'static str,
    engine: &'static str,
    worker_pid: Option<u32>,
    requests: usize,
    replies_served: usize,
    mismatches: usize,
    fallbacks: usize,
    elapsed_ms: f64,
    status: &'static str,
}

#[derive(Serialize)]
struct RpcBenchReport {
    schema: &'static str,
    requests_per_sample: usize,
    samples: usize,
    per_launch_median_us: f64,
    per_launch_p95_us: f64,
    persistent_median_us: f64,
    persistent_p95_us: f64,
    speedup_median: f64,
    status: &'static str,
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

pub fn run_cli(args: &[String]) -> Result<(), String> {
    let sub = args
        .get(1)
        .map(String::as_str)
        .ok_or("missing rpc subcommand")?;
    match sub {
        "emit-worker" => {
            let dir = args.get(2).ok_or("missing DIR")?;
            let mut crate_name = "m23_worker".to_owned();
            let mut i = 3;
            while i < args.len() {
                if args[i] == "--crate" {
                    crate_name = args.get(i + 1).ok_or("missing --crate value")?.clone();
                    i += 2;
                } else {
                    return Err(format!("unexpected option: {}", args[i]));
                }
            }
            emit_rattle_worker(Path::new(dir), &crate_name)?;
            println!(
                "{}",
                serde_json::to_string(&serde_json::json!({
                    "schema": RPC_V1_SCHEMA,
                    "status": "ok",
                    "crate_name": crate_name,
                    "dir": dir,
                }))
                .unwrap()
            );
            Ok(())
        }
        "run" => {
            let mut worker: Option<String> = None;
            let mut sha: Option<String> = None;
            let mut engine = RpcEngine::Shadow;
            let mut requests: usize = 10_000;
            let mut timeout_ms: u64 = 5000;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--worker" => {
                        worker = Some(args.get(i + 1).ok_or("missing --worker")?.clone());
                        i += 2;
                    }
                    "--sha256" => {
                        sha = Some(args.get(i + 1).ok_or("missing --sha256")?.clone());
                        i += 2;
                    }
                    "--engine" => {
                        engine = RpcEngine::parse(args.get(i + 1).ok_or("missing --engine")?)?;
                        i += 2;
                    }
                    "--requests" => {
                        requests = args
                            .get(i + 1)
                            .ok_or("missing --requests")?
                            .parse()
                            .map_err(|_| "invalid --requests")?;
                        i += 2;
                    }
                    "--timeout-ms" => {
                        timeout_ms = args
                            .get(i + 1)
                            .ok_or("missing --timeout-ms")?
                            .parse()
                            .map_err(|_| "invalid --timeout-ms")?;
                        i += 2;
                    }
                    "--json" => i += 1,
                    other => return Err(format!("unexpected option: {other}")),
                }
            }
            let start = Instant::now();
            let timeout = Duration::from_millis(timeout_ms);
            let mut client = match engine {
                RpcEngine::Rust => None,
                RpcEngine::Shadow | RpcEngine::Rattle => {
                    let w = worker.as_deref().ok_or("missing --worker")?;
                    let s = sha.as_deref().ok_or("missing --sha256")?;
                    Some(PersistentWorker::spawn(Path::new(w), s)?)
                }
            };
            let pid = client.as_ref().map(|c| c.pid);
            let mut state: u32 = 0;
            let mut mismatches: usize = 0;
            let mut served: usize = 0;

            for idx in 0..requests {
                let req_id = (idx as u64) + 1;
                if idx % 2 == 0 {
                    let x = (idx & 0xff) as u8;
                    let expected = ref_clamp_percent(x);
                    if let Some(c) = client.as_mut() {
                        let (status, payload) = c.call(req_id, EP_CLAMP_PERCENT, &[x], timeout)?;
                        if status != 0 || payload.len() != 1 || payload[0] != expected {
                            mismatches += 1;
                        }
                    }
                } else {
                    let delta = ((idx & 0x3ff) * 7) as u16;
                    let (exp_next, exp_prev) = ref_accumulate(state, delta);
                    let mut p = Vec::with_capacity(6);
                    p.extend_from_slice(&state.to_le_bytes());
                    p.extend_from_slice(&delta.to_le_bytes());
                    if let Some(c) = client.as_mut() {
                        let (status, payload) = c.call(req_id, EP_ACCUMULATE, &p, timeout)?;
                        if status != 0 || payload.len() != 8 {
                            mismatches += 1;
                        } else {
                            let got_next = u32::from_le_bytes(payload[0..4].try_into().unwrap());
                            let got_prev = u32::from_le_bytes(payload[4..8].try_into().unwrap());
                            if got_next != exp_next || got_prev != exp_prev {
                                mismatches += 1;
                            }
                        }
                    }
                    state = exp_next;
                }
                served += 1;
            }
            let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
            let rep = RpcRunReport {
                schema: RPC_V1_SCHEMA,
                engine: match engine {
                    RpcEngine::Rust => "rust",
                    RpcEngine::Shadow => "shadow",
                    RpcEngine::Rattle => "rattle",
                },
                worker_pid: pid,
                requests,
                replies_served: served,
                mismatches,
                fallbacks: 0,
                elapsed_ms,
                status: if mismatches == 0 && served == requests {
                    "pass"
                } else {
                    "fail"
                },
            };
            println!("{}", serde_json::to_string(&rep).unwrap());
            if rep.status != "pass" {
                return Err(format!("rpc parity failed with {mismatches} mismatches"));
            }
            Ok(())
        }
        "bench" => {
            let mut worker: Option<String> = None;
            let mut sha: Option<String> = None;
            let mut requests: usize = 50;
            let mut samples: usize = 5;
            let mut i = 2;
            while i < args.len() {
                match args[i].as_str() {
                    "--worker" => {
                        worker = Some(args.get(i + 1).ok_or("missing --worker")?.clone());
                        i += 2;
                    }
                    "--sha256" => {
                        sha = Some(args.get(i + 1).ok_or("missing --sha256")?.clone());
                        i += 2;
                    }
                    "--requests" => {
                        requests = args
                            .get(i + 1)
                            .ok_or("missing --requests")?
                            .parse()
                            .map_err(|_| "invalid --requests")?;
                        i += 2;
                    }
                    "--samples" => {
                        samples = args
                            .get(i + 1)
                            .ok_or("missing --samples")?
                            .parse()
                            .map_err(|_| "invalid --samples")?;
                        i += 2;
                    }
                    "--json" => i += 1,
                    other => return Err(format!("unexpected option: {other}")),
                }
            }
            let wpath = Path::new(worker.as_deref().ok_or("missing --worker")?);
            let expected_sha = sha.as_deref().ok_or("missing --sha256")?;
            if requests == 0 || samples == 0 {
                return Err("--requests and --samples must be >= 1".into());
            }
            let timeout = Duration::from_secs(5);
            let mut one_shot_us = Vec::with_capacity(samples);
            let mut persist_us = Vec::with_capacity(samples);

            for s_idx in 0..samples {
                // Alternate order to avoid systematic warm-up bias
                let run_oneshot = || -> Result<f64, String> {
                    let t0 = Instant::now();
                    for r in 0..requests {
                        let mut c = PersistentWorker::spawn(wpath, expected_sha)?;
                        let x = (r & 0xff) as u8;
                        let (st, p) = c.call((r + 1) as u64, EP_CLAMP_PERCENT, &[x], timeout)?;
                        if st != 0 || p != [ref_clamp_percent(x)] {
                            return Err("oneshot bench mismatch".into());
                        }
                    }
                    Ok((t0.elapsed().as_secs_f64() * 1_000_000.0) / (requests as f64))
                };
                let run_persist = || -> Result<f64, String> {
                    let mut c = PersistentWorker::spawn(wpath, expected_sha)?;
                    let t0 = Instant::now();
                    for r in 0..requests {
                        let x = (r & 0xff) as u8;
                        let (st, p) = c.call((r + 1) as u64, EP_CLAMP_PERCENT, &[x], timeout)?;
                        if st != 0 || p != [ref_clamp_percent(x)] {
                            return Err("persistent bench mismatch".into());
                        }
                    }
                    Ok((t0.elapsed().as_secs_f64() * 1_000_000.0) / (requests as f64))
                };
                if s_idx % 2 == 0 {
                    one_shot_us.push(run_oneshot()?);
                    persist_us.push(run_persist()?);
                } else {
                    persist_us.push(run_persist()?);
                    one_shot_us.push(run_oneshot()?);
                }
            }
            one_shot_us.sort_by(|a, b| a.total_cmp(b));
            persist_us.sort_by(|a, b| a.total_cmp(b));
            let os_med = percentile(&one_shot_us, 0.50);
            let os_p95 = percentile(&one_shot_us, 0.95);
            let p_med = percentile(&persist_us, 0.50);
            let p_p95 = percentile(&persist_us, 0.95);
            let speedup = if p_med > 0.0 { os_med / p_med } else { 0.0 };
            let rep = RpcBenchReport {
                schema: RPC_V1_SCHEMA,
                requests_per_sample: requests,
                samples,
                per_launch_median_us: os_med,
                per_launch_p95_us: os_p95,
                persistent_median_us: p_med,
                persistent_p95_us: p_p95,
                speedup_median: speedup,
                status: if speedup >= 2.0 { "pass" } else { "fail" },
            };
            println!("{}", serde_json::to_string(&rep).unwrap());
            if rep.status != "pass" {
                return Err(format!("persistent speedup {speedup:.2}x below 2.0x bound"));
            }
            Ok(())
        }
        other => Err(format!("unknown rpc subcommand: {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_valid_rpc_frame_and_rejects_oversized() {
        let f = encode_req(42, EP_CLAMP_PERCENT, &[200]).unwrap();
        assert_eq!(u32::from_le_bytes(f[0..4].try_into().unwrap()), 14);
        assert_eq!(&f[4..8], b"RPC1");
        assert_eq!(u64::from_le_bytes(f[8..16].try_into().unwrap()), 42);
        assert_eq!(f[16], 0);
        assert_eq!(f[17], 200);
        let big = vec![0u8; MAX_RPC_FRAME];
        assert!(encode_req(1, 0, &big).is_err());
    }
}
