//! Pure algorithmic core for the frozen M28 std-only Rust CLI pilot.

/// Clamp each byte in `input` to `cap`, returning the clamped byte vector.
pub fn clamp_bytes(input: &[u8], cap: u8) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i: usize = 0;
    while i < input.len() {
        let b = input[i];
        if b > cap {
            out.push(cap);
        } else {
            out.push(b);
        }
        i += 1;
    }
    out
}

/// Count how many bytes in `input` strictly exceed `cap`.
pub fn count_above(input: &[u8], cap: u8) -> usize {
    let mut count: usize = 0;
    let mut i: usize = 0;
    while i < input.len() {
        if input[i] > cap {
            count += 1;
        }
        i += 1;
    }
    count
}
