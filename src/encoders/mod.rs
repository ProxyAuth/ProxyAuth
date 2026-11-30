//! Module interne d'encodage/décodage pour remplacer les dépendances externes
//! (base64, base32, hex, urlencoding, data-encoding)

pub mod base64;
pub mod base32;
pub mod hex;
pub mod urlencoding;

pub use base64::{encode_base64, decode_base64, encode_base64_url_safe, decode_base64_url_safe};
pub use base32::{encode_base32, decode_base32};
pub use hex::{encode_hex, decode_hex};
pub use urlencoding::{encode_url, decode_url};

pub mod compat;
