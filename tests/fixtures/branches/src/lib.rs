pub mod limits;

pub mod api {
    use crate::limits::{cap as bound, identity};

    pub fn left(x: u8) -> u8 {
        bound(x)
    }

    pub fn right(x: u8) -> u8 {
        super::limits::cap(x)
    }

    pub fn unrelated(x: bool) -> bool {
        identity(x)
    }
}

pub fn outer(x: u8) -> u8 {
    api::left(x)
}

pub fn first(again: bool) -> bool {
    again && second(false)
}

pub fn second(again: bool) -> bool {
    again && first(false)
}

pub async fn unsupported(x: u8) -> u8 {
    x
}
