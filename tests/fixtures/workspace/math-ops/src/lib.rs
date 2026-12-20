use ct::prelude::*;

pub type ScaledMeter = Distance;

pub fn double_meter(m: ScaledMeter) -> u32 {
    m.scale(2)
}

pub fn unrelated_op(x: u32) -> u32 {
    x.saturating_add(7)
}
