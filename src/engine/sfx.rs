//! Archives inside Windows programs: self-extracting RAR, 7z and ZIP files,
//! and installers that carry a cabinet.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use memchr::memmem;

use super::members::{le16, le32, le64};
use super::zip_backend::zip_payload;
use crate::format::Format;

pub const RAR4_MAGIC: &[u8] = b"Rar!\x1a\x07\x00";
pub const RAR5_MAGIC: &[u8] = b"Rar!\x1a\x07\x01\x00";
pub const SEVENZ_MAGIC: &[u8] = b"7z\xbc\xaf\x27\x1c";

/// Archives start right after the program, or in its resources. This much
/// of a file is searched.
const SCAN: u64 = 32 * 1024 * 1024;

#[derive(Clone, Copy, Debug)]
pub struct Payload {
    pub format: Format,
    pub start: u64,
    pub len: u64,
}

/// Find the archive in a program. `None` for other files and plain programs.
pub fn find(path: &Path) -> Option<Payload> {
    let mut f = File::open(path).ok()?;
    let mut mz = [0u8; 2];
    f.read_exact(&mut mz).ok()?;
    if &mz != b"MZ" {
        return None;
    }
    let size = f.metadata().ok()?.len();
    if let Some((start, len)) = zip_payload(&mut f, size) {
        return Some(Payload { format: Format::Zip, start, len });
    }
    let mut data = Vec::new();
    f.seek(SeekFrom::Start(0)).ok()?;
    f.take(SCAN).read_to_end(&mut data).ok()?;
    [
        (RAR5_MAGIC, Format::Rar5, rar5_ok as fn(&[u8], u64) -> bool),
        (RAR4_MAGIC, Format::Rar4, rar4_ok),
        (SEVENZ_MAGIC, Format::SevenZ, sevenz_ok),
        (b"MSCF", Format::Cab, cab_ok),
    ]
    .into_iter()
    .flat_map(|(magic, format, valid)| {
        // Archivers hold the signatures as text too, so what follows has to
        // be a real header.
        memmem::find_iter(&data, magic)
            .find(|&at| valid(&data[at..], size - at as u64))
            .map(|at| (at as u64, format))
    })
    .min_by_key(|(at, _)| *at)
    .map(|(start, format)| Payload { format, start, len: size - start })
}

/// The main archive header block has type 0x73.
fn rar4_ok(b: &[u8], _: u64) -> bool {
    b.len() > 20 && b[9] == 0x73 && le16(b, 12) >= 13
}

/// CRC-32, size, then type 1 (main) or 4 (encryption).
fn rar5_ok(b: &[u8], _: u64) -> bool {
    let Some(h) = b.get(8..) else { return false };
    if h.len() < 8 {
        return false;
    }
    // The size of a first header fits in one or two 7-bit groups.
    let (size, n) = if h[4] & 0x80 == 0 {
        (h[4] as usize, 1)
    } else {
        ((h[4] & 0x7f) as usize | (h[5] as usize) << 7, 2)
    };
    h.get(4..4 + n + size)
        .is_some_and(|body| crc32fast::hash(body) == le32(h, 0) && matches!(body.get(n), Some(1 | 4)))
}

/// The start header has its own CRC and points inside the file.
fn sevenz_ok(b: &[u8], left: u64) -> bool {
    b.len() >= 32
        && crc32fast::hash(&b[12..32]) == le32(b, 8)
        && le64(b, 12).saturating_add(le64(b, 20)).saturating_add(32) <= left
}

fn cab_ok(b: &[u8], left: u64) -> bool {
    b.len() >= 36
        && le32(b, 4) == 0
        && le32(b, 12) == 0
        && b[25] == 1
        && u64::from(le32(b, 8)) <= left
        && le32(b, 16) < le32(b, 8)
        && le16(b, 26) > 0
        && le16(b, 28) > 0
}
