//! UDF, the file system of DVDs, Blu-rays and Windows setup images.
//!
//! Windows images keep their files only here; their ISO 9660 side holds a
//! single "this disc needs UDF" text file. Physical, sparable and metadata
//! partitions are read. Discs written in several sessions with a virtual
//! allocation table are not.

use std::collections::HashSet;

use super::iso::{Iso, Node, SPARSE};
use super::members::{le16, le32, le64};
use super::Result;
use crate::model::Entry;
use crate::SzError;

const MAX_DIR_BYTES: u64 = 256 * 1024 * 1024;
const MAX_DEPTH: usize = 64;

fn broken(what: &str) -> SzError {
    SzError::Broken(format!("Cannot read the UDF structure ({what})"))
}

/// A piece of a file: byte offset in the image (or [`SPARSE`]) and length.
type Extent = (u64, u64);

enum Map {
    /// Start of the partition in bytes.
    Physical(u64),
    /// Blocks of the metadata file.
    Metadata(Vec<Extent>),
}

struct Udf<'a> {
    iso: &'a mut Iso,
    block: u64,
    maps: Vec<Map>,
}

/// What a (extended) file entry says about a file.
struct Icb {
    kind: u8,
    size: u64,
    mtime: Option<i64>,
    permissions: u32,
    data: Vec<Extent>,
}

/// The tag at the start of every descriptor; `None` if its checksum is off.
fn tag(b: &[u8]) -> Option<u16> {
    let sum = b.get(..16)?.iter().enumerate().filter(|(i, _)| *i != 4).fold(0u8, |a, (_, &x)| a.wrapping_add(x));
    (sum == b[4]).then(|| le16(b, 0))
}

/// Every file and folder, or `None` if the image has no UDF file system.
pub(super) fn walk(iso: &mut Iso) -> Result<Option<Vec<Node>>> {
    for sector in [2048u64, 512, 4096] {
        let last = (iso.len / sector).saturating_sub(1);
        for at in [256, last.saturating_sub(256), last, 512] {
            let Ok(b) = iso.read_at(at * sector, 512) else { continue };
            if tag(&b) != Some(2) || u64::from(le32(&b, 12)) != at {
                continue;
            }
            // The main volume descriptors, then the reserve copy.
            let mut result = Ok(None);
            for ad in [16, 24] {
                let (len, start) = (u64::from(le32(&b, ad)), u64::from(le32(&b, ad + 4)));
                result = walk_volume(iso, sector, start, len / sector).map(Some);
                if result.is_ok() {
                    break;
                }
            }
            return result;
        }
    }
    Ok(None)
}

fn walk_volume(iso: &mut Iso, sector: u64, start: u64, count: u64) -> Result<Vec<Node>> {
    let mut partitions: Vec<(u16, u64)> = Vec::new();
    let mut logical: Option<Vec<u8>> = None;
    for i in 0..count.min(256) {
        let b = iso.read_at((start + i) * sector, sector)?;
        match tag(&b) {
            Some(5) => partitions.push((le16(&b, 22), u64::from(le32(&b, 188)) * sector)),
            Some(6) => logical = Some(b),
            Some(8) | None => break,
            _ => {}
        }
    }
    let lvd = logical.ok_or_else(|| broken("no logical volume"))?;
    let block = u64::from(le32(&lvd, 212));
    if !(512..=65536).contains(&block) {
        return Err(broken("bad block size"));
    }
    let mut udf = Udf { iso, block, maps: Vec::new() };
    let part = |number: u16| {
        partitions
            .iter()
            .find(|(n, _)| *n == number)
            .map(|(_, at)| *at)
            .ok_or_else(|| broken("missing partition"))
    };
    let mut maps = lvd.get(440..).unwrap_or_default();
    for _ in 0..le32(&lvd, 268).min(16) {
        let len = maps.get(1).copied().unwrap_or(0) as usize;
        if len < 6 || len > maps.len() {
            return Err(broken("bad partition map"));
        }
        let (map, rest) = maps.split_at(len);
        maps = rest;
        if map[0] == 1 {
            let start = part(le16(map, 4))?;
            udf.maps.push(Map::Physical(start));
            continue;
        }
        if map[0] != 2 || len < 64 {
            return Err(broken("bad partition map"));
        }
        let start = part(le16(map, 38))?;
        let id = &map[5..28];
        if id.starts_with(b"*UDF Metadata Partition") {
            // The metadata file, or its mirror, holds the partition's blocks.
            let physical = [Map::Physical(start)];
            let all = std::mem::replace(&mut udf.maps, physical.into());
            let icb = [40, 44].iter().find_map(|&o| udf.icb(0, le32(map, o)).ok());
            udf.maps = all;
            let icb = icb.ok_or_else(|| broken("no metadata file"))?;
            udf.maps.push(Map::Metadata(icb.data));
        } else if id.starts_with(b"*UDF Sparable Partition") {
            udf.maps.push(Map::Physical(start));
        } else {
            return Err(SzError::Unsupported("multi-session UDF discs".into()));
        }
    }

    // Logical Volume Contents Use: where the file set descriptor is.
    let (fsd_block, fsd_part) = (le32(&lvd, 252), le16(&lvd, 256));
    let at = udf.locate(fsd_part, fsd_block, 512)?;
    let fsd = udf.read(&at)?;
    if tag(&fsd) != Some(256) {
        return Err(broken("no file set"));
    }
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let root = (le16(&fsd, 408), le32(&fsd, 404));
    udf.walk_dir(root, "", 0, &mut seen, &mut out)?;
    Ok(out)
}

impl Udf<'_> {
    /// Byte ranges of `len` bytes from a logical block.
    fn locate(&self, partition: u16, block: u32, len: u64) -> Result<Vec<Extent>> {
        let at = u64::from(block) * self.block;
        match self.maps.get(partition as usize) {
            Some(Map::Physical(start)) => Ok(vec![(start + at, len)]),
            Some(Map::Metadata(extents)) => {
                let (mut skip, mut left) = (at, len);
                let mut out = Vec::new();
                for &(start, n) in extents {
                    if left == 0 {
                        break;
                    }
                    if skip >= n {
                        skip -= n;
                        continue;
                    }
                    let take = left.min(n - skip);
                    out.push((start.saturating_add(skip), take));
                    left -= take;
                    skip = 0;
                }
                if left > 0 {
                    return Err(broken("block outside the metadata"));
                }
                Ok(out)
            }
            None => Err(broken("unknown partition")),
        }
    }

    fn read(&mut self, extents: &[Extent]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        for &(at, len) in extents {
            if at >= SPARSE {
                out.resize(out.len() + len as usize, 0);
            } else {
                out.extend(self.iso.read_at(at, len)?);
            }
        }
        Ok(out)
    }

    fn icb(&mut self, partition: u16, block: u32) -> Result<Icb> {
        let at = self.locate(partition, block, self.block)?;
        let b = self.read(&at)?;
        // The two kinds differ in where the time and the lists are.
        let (time_at, lens_at, body_at) = match tag(&b) {
            Some(261) => (84, 168, 176),
            Some(266) => (92, 208, 216),
            _ => return Err(broken("bad file entry")),
        };
        if b.len() < body_at {
            return Err(broken("bad file entry"));
        }
        let size = le64(&b, 56);
        let (attrs, ads) = (le32(&b, lens_at) as usize, le32(&b, lens_at + 4) as usize);
        let ads_at = body_at + attrs;
        let list = b.get(ads_at..ads_at + ads).ok_or_else(|| broken("bad file entry"))?.to_vec();
        let data = match le16(&b, 34) & 7 {
            // Small files sit in the entry itself.
            3 => {
                let start = at.first().map_or(0, |e| e.0) + ads_at as u64;
                vec![(start, size.min(ads as u64))]
            }
            kind @ (0 | 1) => self.extents(partition, kind == 1, list, size)?,
            _ => return Err(broken("unknown allocation type")),
        };
        Ok(Icb {
            kind: b[27],
            size,
            mtime: timestamp(&b[time_at..time_at + 12]),
            permissions: le32(&b, 44),
            data,
        })
    }

    /// Follow a file's allocation descriptors up to `size` bytes.
    fn extents(&mut self, partition: u16, long: bool, mut list: Vec<u8>, size: u64) -> Result<Vec<Extent>> {
        let width = if long { 16 } else { 8 };
        let mut out: Vec<Extent> = Vec::new();
        let mut left = size;
        for _ in 0..100_000 {
            let mut next = None;
            for ad in list.chunks_exact(width) {
                let raw = le32(ad, 0);
                let len = u64::from(raw & 0x3fff_ffff);
                let part = if long { le16(ad, 8) } else { partition };
                if len == 0 || left == 0 {
                    break;
                }
                let take = len.min(left);
                match raw >> 30 {
                    0 => {
                        for e in self.locate(part, le32(ad, 4), take)? {
                            // Big files are long runs of extents in a row.
                            match out.last_mut() {
                                Some(last) if last.0 < SPARSE && last.0 + last.1 == e.0 => last.1 += e.1,
                                _ => out.push(e),
                            }
                        }
                    }
                    3 => {
                        next = Some((part, le32(ad, 4)));
                        break;
                    }
                    _ => out.push((SPARSE, take)),
                }
                left -= take;
            }
            let Some((part, block)) = next else { break };
            let at = self.locate(part, block, self.block)?;
            let b = self.read(&at)?;
            if tag(&b) != Some(258) {
                return Err(broken("bad allocation list"));
            }
            let len = le32(&b, 20) as usize;
            list = b.get(24..24 + len).ok_or_else(|| broken("bad allocation list"))?.to_vec();
        }
        if left > 0 {
            out.push((SPARSE, left));
        }
        Ok(out)
    }

    fn walk_dir(
        &mut self,
        (partition, block): (u16, u32),
        prefix: &str,
        depth: usize,
        seen: &mut HashSet<(u16, u32)>,
        out: &mut Vec<Node>,
    ) -> Result<()> {
        if depth > MAX_DEPTH || !seen.insert((partition, block)) {
            return Ok(());
        }
        let dir = self.icb(partition, block)?;
        if dir.size > MAX_DIR_BYTES {
            return Err(broken("folder too large"));
        }
        let data = self.read(&dir.data)?;
        let mut pos = 0;
        while let Some(b) = data.get(pos..).filter(|b| b.len() >= 38) {
            if tag(b) != Some(257) {
                break;
            }
            let (name_len, use_len) = (b[19] as usize, le16(b, 36) as usize);
            let end = 38 + use_len + name_len;
            pos += end.div_ceil(4) * 4;
            let flags = b[18];
            // Deleted, or the link to the parent folder.
            if flags & 0x0c != 0 {
                continue;
            }
            let Some(raw) = b.get(38 + use_len..end) else { break };
            let name = unicode(raw).replace(['/', '\\'], "_");
            if name.is_empty() {
                continue;
            }
            let full = if prefix.is_empty() { name } else { format!("{prefix}/{name}") };
            let place = (le16(b, 28), le32(b, 24));
            let icb = self.icb(place.0, place.1)?;
            let mut e = Entry::new(out.len(), full.clone());
            e.is_dir = flags & 2 != 0 || icb.kind == 4;
            e.method = "Store".into();
            e.modified = icb.mtime.and_then(super::members::local_time);
            e.attributes = Some(attributes(e.is_dir, flags & 1 != 0, icb.permissions));
            let symlink = icb.kind == 12;
            if symlink {
                let target = self.read(&icb.data)?;
                e.extra.push(format!("-> {}", link_target(&target)));
            } else if !e.is_dir {
                e.size = icb.size;
                e.packed = icb.size;
            }
            let is_dir = e.is_dir;
            out.push(Node {
                extents: if is_dir || symlink { Vec::new() } else { icb.data },
                entry: e,
            });
            if is_dir {
                self.walk_dir(place, &full, depth + 1, seen, out)?;
            }
        }
        Ok(())
    }
}

/// Windows attribute bits: folder, hidden, read-only (nobody may write).
fn attributes(is_dir: bool, hidden: bool, permissions: u32) -> u32 {
    const WRITE: u32 = 1 << 1 | 1 << 6 | 1 << 11;
    let read_only = !is_dir && permissions != 0 && permissions & WRITE == 0;
    u32::from(is_dir) << 4 | u32::from(hidden) << 1 | u32::from(read_only)
}

/// OSTA compressed Unicode: 8 or 16 bits per character.
fn unicode(raw: &[u8]) -> String {
    match raw.split_first() {
        Some((8 | 254, rest)) => rest.iter().map(|&b| b as char).collect(),
        Some((16 | 255, rest)) => {
            let units: Vec<u16> = rest.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
            String::from_utf16_lossy(&units)
        }
        _ => String::new(),
    }
}

/// A symbolic link is stored as a list of path components.
fn link_target(mut b: &[u8]) -> String {
    let mut out: Vec<String> = Vec::new();
    while b.len() >= 4 {
        let len = b[1] as usize;
        let name = b.get(4..4 + len).unwrap_or_default();
        match b[0] {
            1 | 2 => out = vec![String::new()],
            3 => out.push("..".into()),
            4 => out.push(".".into()),
            _ => out.push(unicode(name)),
        }
        b = b.get(4 + len..).unwrap_or_default();
    }
    out.join("/")
}

/// 12-byte time with its UTC offset in minutes (-2047: not known).
fn timestamp(b: &[u8]) -> Option<i64> {
    let zone = le16(b, 0) & 0x0fff;
    let offset = i64::from(if zone & 0x800 != 0 { zone as i16 | !0x0fff } else { zone as i16 });
    let date = chrono::NaiveDate::from_ymd_opt(i32::from(le16(b, 2) as i16), b[4].into(), b[5].into())?;
    let t = date.and_hms_opt(b[6].into(), b[7].into(), b[8].min(59).into())?;
    let offset = if (-1440..=1440).contains(&offset) { offset } else { 0 };
    Some(t.and_utc().timestamp() - offset * 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_times_links() {
        assert_eq!(unicode(b"\x08caf\xe9"), "café");
        assert_eq!(unicode(&[16, 0x4f, 0x60, 0x59, 0x7d]), "你好");
        // 2024-03-05 10:20:30 at UTC-1 (-60 minutes).
        let mut t = vec![0u8; 12];
        t[..2].copy_from_slice(&(0x1000u16 | (-60i16 as u16 & 0x0fff)).to_le_bytes());
        t[2..4].copy_from_slice(&2024u16.to_le_bytes());
        t[4..9].copy_from_slice(&[3, 5, 10, 20, 30]);
        assert_eq!(timestamp(&t), Some(1709634030 + 3600));
        let link = [3, 0, 0, 0, 5, 4, 0, 0, 8, b'l', b'i', b'b'];
        assert_eq!(link_target(&link), "../lib");
    }

    #[test]
    fn attribute_bits() {
        assert_eq!(attributes(true, false, 0), 0x10);
        assert_eq!(attributes(false, true, 0x7fff), 0x02);
        assert_eq!(attributes(false, false, 0x1084), 0x01);
    }
}
