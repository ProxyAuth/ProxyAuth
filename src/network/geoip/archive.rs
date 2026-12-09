// Copyright 2025 Vladimir Souchet
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Decryption of the encrypted `IPDB1` archive produced by the ipdb
//! project, and streaming import of its tables into a local LMDB env.
//!
//! Wire format (see the module docs in `super` for the full layout):
//! every chunk is `[u32 ct_len][nonce 12][ChaCha20-Poly1305 ciphertext
//! || 16-byte tag]`; the nonce is the chunk index as u32 LE followed by
//! 8 zero bytes. The key is the 32 bytes decoded from the 64-character
//! hex string configured in `config.json`.

use std::io::Read;

use chacha20poly1305::ChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit};

const MAGIC: &[u8; 5] = b"IPDB1";
const TABLE_END: u32 = 0xFFFF_FFFF;

impl From<heed::Error> for ArchiveError {
    fn from(e: heed::Error) -> Self {
        ArchiveError::Heed(e)
    }
}

/// Errors produced while decrypting / importing an archive.
#[derive(Debug, thiserror::Error)]
pub enum ArchiveError {
    #[error("heed error: {0}")]
    Heed(heed::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("database error: {0}")]
    Db(String),
    #[error("crypto error: {0}")]
    Crypto(String),
    #[error("invalid archive format: {0}")]
    BadFormat(String),
    #[error("invalid key: {0}")]
    BadKey(String),
}

/// Decodes the 64-character hex key into 32 raw bytes.
pub fn parse_key(hex_key: &str) -> Result<[u8; 32], ArchiveError> {
    let bytes = hex::decode(hex_key.trim()).map_err(|e| ArchiveError::BadKey(e.to_string()))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| ArchiveError::BadKey("key must be 32 bytes (64 hex chars)".into()))?;
    Ok(arr)
}

/// Reads and decrypts the archive from `reader`, importing every table
/// into the LMDB environment rooted at `target_path`.
///
/// Streams chunk-by-chunk: only one decrypted chunk (64 KiB) is held in
/// memory at a time, so the import RAM usage stays bounded regardless of
/// the database size.
pub fn import_archive(
    key: &[u8; 32],
    target_path: &str,
    reader: &mut dyn Read,
) -> Result<u64, ArchiveError> {
    let cipher =
        ChaCha20Poly1305::new_from_slice(key).map_err(|e| ArchiveError::Crypto(e.to_string()))?;

    // Clear header: magic + version.
    let mut magic = [0u8; 5];
    reader.read_exact(&mut magic)?;
    if &magic != MAGIC {
        return Err(ArchiveError::BadFormat(
            "bad magic (not an IPDB1 archive?)".into(),
        ));
    }
    let mut buf8 = [0u8; 8];
    reader.read_exact(&mut buf8)?;
    let version = u64::from_le_bytes(buf8);
    tracing::info!(version, "GeoIP: archive header OK");

    // Reuse the environment already opened by `geoip::init` when possible.
    // heed refuses to open the same LMDB path twice ("environment already
    // open"), so when the background sync runs while the store is open,
    // the importer must use that handle. Falls back to opening its own env
    // when the store is not initialised (e.g. tests, or geoip disabled).
    let env = match super::env_for_import() {
        Some(env) => env,
        None => {
            // Same as `geoip::init`: heed refuses a path whose directory
            // does not exist, so create it before opening.
            std::fs::create_dir_all(target_path)?;
            unsafe {
                heed::EnvOpenOptions::new()
                    .map_size(64 * 1024 * 1024 * 1024)
                    .max_dbs(8)
                    .open(target_path)?
            }
        }
    };

    let mut plain = ChunkReader::new(reader, &cipher);

    let mut txn = env
        .write_txn()
        .map_err(|e: heed::Error| ArchiveError::Db(e.to_string()))?;
    let n_tables = plain.read_u64()?;
    tracing::info!(n_tables, "GeoIP: importing tables");

    let mut total_entries: u64 = 0;
    for _t in 0..n_tables {
        let name_len = plain.read_u32()? as usize;
        let name = plain.read_exact(name_len)?;
        let table_name = String::from_utf8_lossy(&name).to_string();
        let declared = plain.read_u64()?; // entry count written by ipdb export

        let dbi = env
            .create_database::<heed::types::Bytes, heed::types::Bytes>(&mut txn, Some(&table_name))
            .map_err(db_err)?;
        // Mirror the remote database exactly: purge stale local entries
        // (prefixes removed upstream) before re-importing. Same
        // transaction, so readers never see a half-replaced table.
        dbi.clear(&mut txn).map_err(db_err)?;
        let mut count: u64 = 0;
        loop {
            let k_len = plain.read_u32()?;
            if k_len == TABLE_END {
                break;
            }
            let k = plain.read_exact(k_len as usize)?;
            let v_len = plain.read_u32()? as usize;
            let v = plain.read_exact(v_len)?;
            dbi.put(&mut txn, k.as_slice(), v.as_slice())
                .map_err(db_err)?;
            count += 1;
        }
        // Guard against truncated archives: the exporter writes the real
        // entry count, so a mismatch means the download was cut short.
        if count != declared {
            return Err(ArchiveError::BadFormat(format!(
                "table {table_name}: {declared} entries declared but {count} read (truncated archive?)"
            )));
        }
        tracing::info!(table = %table_name, entries = count, "GeoIP: table imported");
        total_entries += count;
    }
    txn.commit().map_err(db_err)?;
    tracing::info!(entries = total_entries, version, "GeoIP: import complete");
    Ok(version)
}

fn db_err(e: heed::Error) -> ArchiveError {
    ArchiveError::Db(e.to_string())
}

/// Sequential reader that decrypts one chunk at a time.
struct ChunkReader<'a> {
    reader: &'a mut dyn Read,
    cipher: &'a ChaCha20Poly1305,
    buf: Vec<u8>,
    pos: usize,
    idx: u32,
}

impl<'a> ChunkReader<'a> {
    fn new(reader: &'a mut dyn Read, cipher: &'a ChaCha20Poly1305) -> Self {
        Self {
            reader,
            cipher,
            buf: Vec::new(),
            pos: 0,
            idx: 0,
        }
    }

    /// Decrypts the next chunk into the buffer.
    fn fill(&mut self) -> Result<(), ArchiveError> {
        let mut b = [0u8; 4];
        self.reader.read_exact(&mut b)?;
        let ct_len = u32::from_le_bytes(b) as usize;
        let mut nonce = [0u8; 12];
        self.reader.read_exact(&mut nonce)?;
        let mut ct = vec![0u8; ct_len];
        self.reader.read_exact(&mut ct)?;
        let nonce_arr = chacha20poly1305::Nonce::try_from(&nonce[..])
            .map_err(|_| ArchiveError::BadFormat("bad nonce length".into()))?;
        let pt = self
            .cipher
            .decrypt(&nonce_arr, ct.as_slice())
            .map_err(|e| ArchiveError::Crypto(e.to_string()))?;
        self.buf = pt;
        self.pos = 0;
        self.idx += 1;
        Ok(())
    }

    /// Ensures at least `n` plaintext bytes are buffered.
    ///
    /// A chunk holds at most 64 KiB plaintext bytes. If a caller asks for
    /// more than a full chunk (e.g. a large value spanning several
    /// chunks), we keep filling until enough bytes are available,
    /// concatenating the decrypted chunks in order.
    fn ensure(&mut self, n: usize) -> Result<(), ArchiveError> {
        // Fill chunks until we have at least `n` plaintext bytes buffered.
        // Each fill() replaces buf with one decrypted chunk; we concatenate
        // the leftovers in order until the requested amount is available.
        while self.buf.len() - self.pos < n {
            if self.buf.len() == self.pos {
                // Buffer empty: decrypt the next chunk.
                self.fill()?;
            } else {
                // Buffer has leftover bytes but not enough: keep them and
                // decrypt one more chunk, then append.
                let leftover = self.buf[self.pos..].to_vec();
                self.buf.clear();
                self.pos = 0;
                self.fill()?;
                let new_chunk = std::mem::take(&mut self.buf);
                self.buf = [leftover, new_chunk].concat();
                self.pos = 0;
            }
        }
        Ok(())
    }

    fn read_exact(&mut self, n: usize) -> Result<Vec<u8>, ArchiveError> {
        self.ensure(n)?;
        let out = self.buf[self.pos..self.pos + n].to_vec();
        self.pos += n;
        Ok(out)
    }

    fn read_u32(&mut self) -> Result<u32, ArchiveError> {
        self.ensure(4)?;
        let v = u32::from_le_bytes(self.buf[self.pos..self.pos + 4].try_into().unwrap());
        self.pos += 4;
        Ok(v)
    }

    fn read_u64(&mut self) -> Result<u64, ArchiveError> {
        self.ensure(8)?;
        let v = u64::from_le_bytes(self.buf[self.pos..self.pos + 8].try_into().unwrap());
        self.pos += 8;
        Ok(v)
    }
}
