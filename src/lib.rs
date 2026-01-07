#![no_std]
#![forbid(unsafe_code)]

mod simeck32;
mod simeck64;
mod simon32;
mod simon64;
mod speck32;
mod speck64;
mod whitening;

pub use simeck32::Simeck32;
pub use simeck64::Simeck64;
pub use simon32::Simon32;
pub use simon64::Simon64;
pub use speck32::Speck32;
pub use speck64::Speck64;

pub use whitening::{
    Simeck32Whitened, Simeck64Whitened, Simon32Whitened, Simon64Whitened, Speck32Whitened,
    Speck64Whitened,
};
