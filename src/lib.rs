#![no_std]
#![forbid(unsafe_code)]

mod simeck32;
mod simeck64;
mod simon32;
mod simon48;
mod simon64;
mod simon96;
mod speck32;
mod speck48;
mod speck64;
mod speck96;
mod whitening;

pub use simeck32::Simeck32;
pub use simeck64::Simeck64;
pub use simon32::Simon32;
pub use simon48::Simon48;
pub use simon64::Simon64;
pub use simon96::Simon96;
pub use speck32::Speck32;
pub use speck48::Speck48;
pub use speck64::Speck64;
pub use speck96::Speck96;

pub use whitening::{
    Simeck32Whitened, Simeck64Whitened, Simon32Whitened, Simon48Whitened, Simon64Whitened,
    Simon96Whitened, Speck32Whitened, Speck48Whitened, Speck64Whitened, Speck96Whitened,
};
