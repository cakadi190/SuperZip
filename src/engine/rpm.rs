//! RPM packages: headers followed by a compressed CPIO archive.

use std::io::{self, Read};
use std::path::Path;

use super::codec::Codec;
use super::members::{be32, damaged, skip, Visit};
use super::{cpio, ReadCtx, Result};
use crate::SzError;

pub const MAGIC: &[u8] = &[0xed, 0xab, 0xee, 0xdb];
const TAG_PAYLOAD_COMPRESSOR: u32 = 1125;

/// Read one header block and return the payload compressor it names.
fn header(r: &mut dyn Read, padded: bool) -> io::Result<Option<String>> {
    let mut h = [0u8; 16];
    r.read_exact(&mut h)?;
    if h[..3] != [0x8e, 0xad, 0xe8] {
        return Err(damaged("bad header"));
    }
    let (count, size) = (be32(&h, 8) as usize, be32(&h, 12) as usize);
    if count > 1 << 16 || size > 256 * 1024 * 1024 {
        return Err(damaged("bad header"));
    }
    let mut index = vec![0u8; count * 16];
    r.read_exact(&mut index)?;
    let mut store = vec![0u8; size];
    r.read_exact(&mut store)?;
    if padded {
        skip(r, (8 - size as u64 % 8) % 8)?;
    }
    let compressor = index
        .chunks_exact(16)
        .find(|e| be32(e, 0) == TAG_PAYLOAD_COMPRESSOR)
        .and_then(|e| store.get(be32(e, 8) as usize..))
        .map(|s| {
            let end = s.iter().position(|&b| b == 0).unwrap_or(s.len());
            String::from_utf8_lossy(&s[..end]).into_owned()
        });
    Ok(compressor)
}

pub(super) fn walk(path: &Path, ctx: &ReadCtx, visit: &mut Visit) -> Result<()> {
    let broken = |e: io::Error| SzError::Broken(format!("Cannot read the package: {e}"));
    let mut r = Codec::Plain.decoder(super::open_source(path)?)?;
    let mut lead = [0u8; 96];
    r.read_exact(&mut lead).map_err(broken)?;
    if !lead.starts_with(MAGIC) {
        return Err(broken(damaged("bad signature")));
    }
    header(&mut r, true).map_err(broken)?; // signatures
    let named = header(&mut r, false).map_err(broken)?;
    let mut head = Vec::new();
    r.by_ref().take(16).read_to_end(&mut head).map_err(broken)?;
    let codec = Codec::sniff(&head)
        .or_else(|| named.as_deref().and_then(Codec::from_name))
        .unwrap_or(Codec::Plain);
    let mut payload = codec.decoder(io::Cursor::new(head).chain(r)).map_err(broken)?;
    cpio::walk_stream(&mut payload, codec.label(), ctx, visit)
}
