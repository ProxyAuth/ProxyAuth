//! Internal encoding/decoding module replacing external dependencies
//! (base64, base32, hex, urlencoding, data-encoding)

pub mod base32;
pub mod base64;
pub mod hex;
pub mod urlencoding;

pub mod compat;
