pub fn cap(x: u8) -> u8 {
    if x > 100 { 100 } else { x }
}

pub fn identity(x: bool) -> bool {
    x
}
