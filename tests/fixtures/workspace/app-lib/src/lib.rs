use core_types_lib::prelude::*;
use math_ops::{double_meter, unrelated_op};

pub fn caller_double(v: u32) -> u32 {
    double_meter(Meter(v))
}

pub fn caller_scale(v: u32) -> u32 {
    let d: Distance = Meter(v);
    d.scaled_plus_one(3)
}

pub fn caller_ufcs(v: u32) -> u32 {
    <Distance as Scale>::scale(&Meter(v), 4)
}

pub fn caller_fast(v: u32) -> u32 {
    core_types_lib::fast_path(v)
}

pub fn caller_unrelated(v: u32) -> u32 {
    unrelated_op(v)
}
