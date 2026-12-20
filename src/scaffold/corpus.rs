//! Deterministic chunked binary wire corpus & conditional negative probe generator (`rattle-anything/wire-v1`).
use crate::scaffold::{
    types::{ArgTy, CHUNK_TARGET_BYTES, ScalarTy, UnitSig, encode_scalar_le, encode_witness_input},
    validate::Witness,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, fs::File, io::Read};

const PUBLIC_SEED: u64 = 20261219;
const SEEDED_COUNT: usize = 128;
const HOLDOUT_COUNT: usize = 32;
const BOUNDARY_CAP: usize = 256;

fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e3779b97f4a7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
    z ^ (z >> 31)
}

fn scalar_boundaries(ty: ScalarTy) -> Vec<i128> {
    match ty {
        ScalarTy::Bool => vec![0, 1],
        ScalarTy::U8 => vec![0, 1, 2, 127, 128, 254, 255],
        ScalarTy::U16 => vec![0, 1, 2, 255, 256, 32767, 32768, 65534, 65535],
        ScalarTy::U32 => vec![
            0,
            1,
            2,
            255,
            256,
            65535,
            65536,
            i32::MAX as i128,
            (i32::MAX as i128) + 1,
            (u32::MAX - 1) as i128,
            u32::MAX as i128,
        ],
        ScalarTy::U64 | ScalarTy::Usize => vec![
            0,
            1,
            2,
            255,
            256,
            65535,
            u32::MAX as i128,
            (u32::MAX as i128) + 1,
            i64::MAX as i128,
            (i64::MAX as i128) + 1,
            (u64::MAX - 1) as i128,
            u64::MAX as i128,
        ],
        ScalarTy::I8 => vec![-128, -127, -2, -1, 0, 1, 2, 126, 127],
        ScalarTy::I16 => vec![
            -32768, -32767, -256, -129, -128, -2, -1, 0, 1, 2, 127, 128, 32766, 32767,
        ],
        ScalarTy::I32 => vec![
            i32::MIN as i128,
            (i32::MIN + 1) as i128,
            -65536,
            -2,
            -1,
            0,
            1,
            2,
            65535,
            (i32::MAX - 1) as i128,
            i32::MAX as i128,
        ],
        ScalarTy::I64 | ScalarTy::Isize => vec![
            i64::MIN as i128,
            (i64::MIN + 1) as i128,
            i32::MIN as i128,
            -2,
            -1,
            0,
            1,
            2,
            i32::MAX as i128,
            (i64::MAX - 1) as i128,
            i64::MAX as i128,
        ],
    }
}

fn encode_arg_boundaries(ty: &ArgTy, max_slice_len: usize) -> Vec<Vec<u8>> {
    match ty {
        ArgTy::Scalar { ty } => scalar_boundaries(*ty)
            .into_iter()
            .map(|n| {
                let mut b = Vec::new();
                encode_scalar_le(*ty, n, &mut b);
                b
            })
            .collect(),
        ArgTy::ByteArray { len, .. } => {
            let mut out = vec![
                vec![0u8; *len],
                vec![0xffu8; *len],
                (0..*len).map(|i| (i & 0xff) as u8).collect(),
            ];
            let mut first = vec![0u8; *len];
            first[0] = 1;
            out.push(first);
            if *len > 1 {
                let mut last = vec![0u8; *len];
                last[*len - 1] = 1;
                out.push(last);
            }
            out
        }
        ArgTy::ByteSlice => {
            let mut slices: Vec<Vec<u8>> = vec![vec![], vec![0], vec![1], vec![0xff]];
            for n in [64usize, max_slice_len.saturating_sub(1), max_slice_len] {
                if n > 1 && n <= max_slice_len {
                    slices.push(vec![0u8; n]);
                    slices.push(vec![0xffu8; n]);
                }
            }
            slices
                .into_iter()
                .map(|s| {
                    let mut b = Vec::with_capacity(4 + s.len());
                    b.extend_from_slice(&(s.len() as u32).to_le_bytes());
                    b.extend_from_slice(&s);
                    b
                })
                .collect()
        }
    }
}

fn sample_arg(ty: &ArgTy, max_slice_len: usize, state: &mut u64) -> Vec<u8> {
    let mut b = Vec::new();
    match ty {
        ArgTy::Scalar { ty } => match ty {
            ScalarTy::Bool => b.push((splitmix64(state) & 1) as u8),
            ScalarTy::U8 | ScalarTy::I8 => b.push(splitmix64(state) as u8),
            ScalarTy::U16 | ScalarTy::I16 => {
                b.extend_from_slice(&(splitmix64(state) as u16).to_le_bytes())
            }
            ScalarTy::U32 | ScalarTy::I32 => {
                b.extend_from_slice(&(splitmix64(state) as u32).to_le_bytes())
            }
            ScalarTy::U64 | ScalarTy::Usize | ScalarTy::I64 | ScalarTy::Isize => {
                b.extend_from_slice(&splitmix64(state).to_le_bytes())
            }
        },
        ArgTy::ByteArray { len, .. } => {
            b.reserve(*len);
            for _ in 0..*len {
                b.push(splitmix64(state) as u8);
            }
        }
        ArgTy::ByteSlice => {
            let cap = max_slice_len.min(256) + 1;
            let len = (splitmix64(state) as usize) % cap;
            b.extend_from_slice(&(len as u32).to_le_bytes());
            for _ in 0..len {
                b.push(splitmix64(state) as u8);
            }
        }
    }
    b
}

fn encode_exhaustive_record(sig: &UnitSig, mut index: u64) -> Vec<u8> {
    if sig.params.is_empty() {
        return vec![0];
    }
    let mut out = Vec::new();
    for p in &sig.params {
        let base = p.ty.radix();
        let digit = index % base;
        index /= base;
        match &p.ty {
            ArgTy::Scalar { ty } => match ty {
                ScalarTy::Bool => out.push(digit as u8),
                ScalarTy::U8 | ScalarTy::I8 => out.push(digit as u8),
                ScalarTy::U16 | ScalarTy::I16 => {
                    out.extend_from_slice(&(digit as u16).to_le_bytes())
                }
                _ => unreachable!("non-exhaustive type in exhaustive generator"),
            },
            ArgTy::ByteArray { len: 1, .. } => out.push(digit as u8),
            ArgTy::ByteArray { len: 2, .. } => out.extend_from_slice(&(digit as u16).to_le_bytes()),
            _ => unreachable!("non-exhaustive type in exhaustive generator"),
        }
    }
    out
}

fn chunk_records(records: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut batches = Vec::new();
    let mut current = Vec::new();
    for rec in records {
        if !current.is_empty() && current.len() + rec.len() > CHUNK_TARGET_BYTES {
            batches.push(std::mem::take(&mut current));
        }
        current.extend_from_slice(rec);
    }
    if !current.is_empty() {
        batches.push(current);
    }
    batches
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0xf) as usize] as char);
    }
    out
}

#[derive(Serialize)]
pub struct NegativeProbe {
    pub label: String,
    pub stdin_hex: String,
    pub expected_exit: i32,
}

#[derive(Serialize)]
pub struct PublicCorpus {
    pub exhaustive: bool,
    pub total_records: usize,
    pub boundary_cases: usize,
    pub boundary_truncated: bool,
    pub boundary_dropped: usize,
    pub witness_cases: usize,
    pub literal_neighbor_cases: usize,
    pub seeded_cases: usize,
    pub batches_hex: Vec<String>,
    pub valid_record_hex: String,
    pub truncation_applicable: bool,
    pub negative_probes: Vec<NegativeProbe>,
}

pub fn generate_public_corpus(
    sig: &UnitSig,
    witnesses: &[Witness],
    body_literals: &[i128],
    max_slice_len: usize,
) -> Result<PublicCorpus, String> {
    let mut records: Vec<Vec<u8>> = Vec::new();
    let mut seen: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut boundary_cases = 0usize;
    let mut boundary_truncated = false;
    let mut boundary_dropped = 0usize;
    let mut witness_cases = 0usize;
    let mut literal_neighbor_cases = 0usize;
    let mut seeded_cases = 0usize;

    let exhaustive = sig.is_exhaustive();
    if exhaustive {
        let total = sig.domain_size();
        for idx in 0..total {
            let rec = encode_exhaustive_record(sig, idx);
            if seen.insert(rec.clone()) {
                records.push(rec);
            }
        }
        boundary_cases = records.len();
    } else {
        // 1. Cartesian boundary matrix (capped at BOUNDARY_CAP, tracking any dropped count).
        let per_arg: Vec<Vec<Vec<u8>>> = sig
            .params
            .iter()
            .map(|p| encode_arg_boundaries(&p.ty, max_slice_len))
            .collect();
        let total_product = per_arg
            .iter()
            .fold(1usize, |acc, v| acc.saturating_mul(v.len()));
        let mut combos: Vec<Vec<u8>> = vec![Vec::new()];
        for choices in &per_arg {
            let mut next = Vec::new();
            'outer: for prefix in &combos {
                for ch in choices {
                    let mut row = prefix.clone();
                    row.extend_from_slice(ch);
                    next.push(row);
                    if next.len() >= BOUNDARY_CAP {
                        break 'outer;
                    }
                }
            }
            combos = next;
        }
        if total_product > BOUNDARY_CAP {
            boundary_truncated = true;
            boundary_dropped = total_product - combos.len();
        }
        for rec in combos {
            if seen.insert(rec.clone()) {
                records.push(rec);
                boundary_cases += 1;
            }
        }

        // 2. Contract witness inputs (S1).
        for w in witnesses {
            let rec = encode_witness_input(sig, &w.input, max_slice_len)?;
            if seen.insert(rec.clone()) {
                records.push(rec);
                witness_cases += 1;
            }
        }

        // 3. AST body integer literals +/- 1 (S1).
        if !body_literals.is_empty() {
            let defaults: Vec<Vec<u8>> = per_arg.iter().map(|v| v[0].clone()).collect();
            for (p_idx, param) in sig.params.iter().enumerate() {
                let ArgTy::Scalar { ty } = param.ty else {
                    continue;
                };
                let Some((lo, hi)) = ty.int_bounds() else {
                    continue;
                };
                for &lit in body_literals {
                    for delta in [-1i128, 0, 1] {
                        let cand = lit.saturating_add(delta).clamp(lo, hi);
                        let mut rec = Vec::new();
                        for (j, def) in defaults.iter().enumerate() {
                            if j == p_idx {
                                encode_scalar_le(ty, cand, &mut rec);
                            } else {
                                rec.extend_from_slice(def);
                            }
                        }
                        if seen.insert(rec.clone()) {
                            records.push(rec);
                            literal_neighbor_cases += 1;
                        }
                    }
                }
            }
        }

        // 4. Deterministic SplitMix64 seeded public batch (128 cases).
        let mut state = PUBLIC_SEED;
        let mut attempts = 0usize;
        while seeded_cases < SEEDED_COUNT && attempts < SEEDED_COUNT * 8 {
            attempts += 1;
            let mut rec = Vec::new();
            for param in &sig.params {
                rec.extend_from_slice(&sample_arg(&param.ty, max_slice_len, &mut state));
            }
            if seen.insert(rec.clone()) {
                records.push(rec);
                seeded_cases += 1;
            }
        }
    }

    let valid_record = records
        .first()
        .cloned()
        .unwrap_or_else(|| encode_exhaustive_record(sig, 0));

    // Conditional negative wire probes (B12, I9, S8).
    let mut negative_probes = vec![NegativeProbe {
        label: "empty_stdin".into(),
        stdin_hex: String::new(),
        expected_exit: 0,
    }];

    let truncation_applicable = sig.min_record_width() > 1;
    if truncation_applicable {
        for cut in [1usize, valid_record.len().saturating_sub(1)] {
            if cut > 0 && cut < valid_record.len() {
                negative_probes.push(NegativeProbe {
                    label: format!("truncated_{cut}_bytes"),
                    stdin_hex: hex_encode(&valid_record[..cut]),
                    expected_exit: 2,
                });
            }
        }
    }

    if sig.params.is_empty() {
        for bad in [1u8, 0xff] {
            negative_probes.push(NegativeProbe {
                label: format!("invalid_trigger_{bad:#04x}"),
                stdin_hex: hex_encode(&[bad]),
                expected_exit: 2,
            });
        }
    }

    if sig.has_bool() {
        // Corrupt the first bool argument's byte in valid_record.
        let mut offset = 0usize;
        for p in &sig.params {
            if matches!(p.ty, ArgTy::Scalar { ty: ScalarTy::Bool }) {
                for bad in [2u8, 0xff] {
                    let mut mutated = valid_record.clone();
                    mutated[offset] = bad;
                    negative_probes.push(NegativeProbe {
                        label: format!("invalid_bool_{bad:#04x}"),
                        stdin_hex: hex_encode(&mutated),
                        expected_exit: 2,
                    });
                }
                break;
            }
            offset += p.ty.min_wire_width();
        }
    }

    if sig.has_slice() {
        let mut overlong = Vec::new();
        for p in &sig.params {
            match &p.ty {
                ArgTy::Scalar { ty } => overlong.extend(std::iter::repeat_n(0u8, ty.wire_width())),
                ArgTy::ByteArray { len, .. } => overlong.extend(std::iter::repeat_n(0u8, *len)),
                ArgTy::ByteSlice => {
                    let bad_len = (max_slice_len + 1) as u32;
                    overlong.extend_from_slice(&bad_len.to_le_bytes());
                    overlong.extend(std::iter::repeat_n(0xffu8, bad_len as usize));
                }
            }
        }
        negative_probes.push(NegativeProbe {
            label: format!("overlong_slice_{}", max_slice_len + 1),
            stdin_hex: hex_encode(&overlong),
            expected_exit: 2,
        });
    }

    let batches = chunk_records(&records);
    Ok(PublicCorpus {
        exhaustive,
        total_records: records.len(),
        boundary_cases,
        boundary_truncated,
        boundary_dropped,
        witness_cases,
        literal_neighbor_cases,
        seeded_cases,
        batches_hex: batches.iter().map(|b| hex_encode(b)).collect(),
        valid_record_hex: hex_encode(&valid_record),
        truncation_applicable,
        negative_probes,
    })
}

#[derive(Serialize)]
pub struct HoldoutCorpus {
    pub private_cases: usize,
    pub private_sha256: String,
    pub batches_hex: Vec<String>,
}

pub fn generate_holdout_corpus(
    sig: &UnitSig,
    max_slice_len: usize,
    exclude_hex_batches: &[String],
) -> Result<HoldoutCorpus, String> {
    if sig.is_exhaustive() {
        return Ok(HoldoutCorpus {
            private_cases: 0,
            private_sha256: String::new(),
            batches_hex: Vec::new(),
        });
    }
    let mut seed_bytes = [0u8; 8];
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut seed_bytes))
        .map_err(|e| format!("failed to read /dev/urandom: {e}"))?;
    let mut state = u64::from_le_bytes(seed_bytes);

    let mut seen: BTreeSet<Vec<u8>> = BTreeSet::new();
    // Avoid duplicating exact single-record payloads if passed.
    for h in exclude_hex_batches {
        if let Ok(raw) = decode_hex(h) {
            seen.insert(raw);
        }
    }

    let mut records = Vec::with_capacity(HOLDOUT_COUNT);
    let mut attempts = 0usize;
    while records.len() < HOLDOUT_COUNT && attempts < HOLDOUT_COUNT * 16 {
        attempts += 1;
        let mut rec = Vec::new();
        for param in &sig.params {
            rec.extend_from_slice(&sample_arg(&param.ty, max_slice_len, &mut state));
        }
        if seen.insert(rec.clone()) {
            records.push(rec);
        }
    }
    if records.len() != HOLDOUT_COUNT {
        return Err("could not draw 32 distinct holdout cases".into());
    }
    let mut digest_hasher = Sha256::new();
    for rec in &records {
        digest_hasher.update(Sha256::digest(rec));
    }
    let private_sha256 = format!("{:x}", digest_hasher.finalize());
    let batches = chunk_records(&records);
    Ok(HoldoutCorpus {
        private_cases: records.len(),
        private_sha256,
        batches_hex: batches.iter().map(|b| hex_encode(b)).collect(),
    })
}

fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err("odd hex length".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}
