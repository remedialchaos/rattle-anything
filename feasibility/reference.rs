fn clamp_percent(x: u8) -> u8 {
    if x > 100 { 100 } else { x }
}

fn main() {
    for x in 0..=u8::MAX {
        println!("{x},{}", clamp_percent(x));
    }
}
