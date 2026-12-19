// Compiled only with the fixed, source-checked presence_only slice.
fn count_nonzero(bytes: &[u8]) -> usize {
    assert!(bytes.len() <= 4098);
    let mut count = 0;
    for &byte in bytes {
        count += usize::from(byte != 0);
    }
    count
}

fn main() {
    use std::io::Read;
    let mut input = Vec::new();
    std::io::stdin()
        .take(600_000)
        .read_to_end(&mut input)
        .unwrap();
    let mut rows = input.as_slice();
    while !rows.is_empty() {
        let size = u16::from_le_bytes([rows[1], rows[2]]) as usize;
        let data = &rows[3..3 + size];
        match rows[0] {
            0 => println!("{}", presence_only(std::str::from_utf8(data).unwrap())),
            1 => println!("{}", count_nonzero(data)),
            _ => panic!("unknown row"),
        }
        rows = &rows[3 + size..];
    }
}
