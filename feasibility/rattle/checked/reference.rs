/// Accept a percentage or return the original out-of-range byte as an error.
fn checked_percent(x: u8) -> Result<u8, u8> {
    match x {
        0..=100 => Ok(x),
        other => Err(other),
    }
}

fn main() {
    for x in 0..=u8::MAX {
        println!("{x},{:?}", checked_percent(x));
    }
}
