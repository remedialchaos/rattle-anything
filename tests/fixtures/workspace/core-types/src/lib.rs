#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Meter(pub u32);

pub type Distance = Meter;

pub trait Scale {
    fn scale(&self, factor: u32) -> u32;
    fn scaled_plus_one(&self, factor: u32) -> u32 {
        self.scale(factor).saturating_add(1)
    }
}

impl Scale for Meter {
    fn scale(&self, factor: u32) -> u32 {
        self.0.saturating_mul(factor)
    }
}

pub mod prelude {
    pub use crate::{Distance, Meter, Scale};

    pub fn tag(x: u32) -> u32 {
        x.saturating_add(1)
    }
}

#[cfg(feature = "sibling_only")]
pub fn sibling_only_fn() -> u32 {
    999
}

#[cfg(feature = "dev_only")]
pub fn dev_only_fn() -> u32 {
    888
}

#[cfg(feature = "fast")]
pub fn fast_path(x: u32) -> u32 {
    x.saturating_mul(2)
}

#[cfg(not(feature = "fast"))]
pub fn fast_path(x: u32) -> u32 {
    x.saturating_add(1)
}
