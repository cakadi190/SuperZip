//! CPIO archives: "newc" (070701 / 070702), "odc" (070707) and the old
//! binary format in either byte order. Also the payload of RPM packages.

use std::collections::HashMap;
use std::io::{self, Read};
use std::path::Path;

use super::codec::Codec;
use super::members::{clean_name, damaged, local_time, skip, Exact, Visit};
use super::text::decode_name;
use super::{ReadCtx, Result};
use crate::model::Entry;
use crate::SzError;

const TRAILER: &[u8] = b"TRAILER!!!";
/// Names and link targets longer than this are damage.
const MAX_NAME: u64 = 64 * 1024;

pub fn is_cpio(head: &[u8]) -> bool {
    matches!(head.get(..6), Some(b"070701" | b"070702" | b"070707"))
        || matches!(head, [0xc7, 0x71, ..] | [0x71, 0xc7, ..])
            && head.len() >= 26
            && old_binary(head).is_sane()
}

struct Header {
    ino: (u64, u64),
    mode: u32,
    links: u64,
    mtime: i64,
    size: u64,
    name_len: u64,
    /// Header and name, and the data, are padded to this many bytes.
    align: u64,
    header_len: u64,
}

fn number(b: &[u8], radix: u32) -> io::Result<u64> {
    std::str::from_utf8(b)
        .ok()
        .and_then(|s| u64::from_str_radix(s.trim(), radix).ok())
        .ok_or_else(|| damaged("bad CPIO header"))
}

impl Header {
    /// The two-byte magic of the old format is weak: ask for a sane type and
    /// name length too before calling a file a CPIO archive.
    fn is_sane(&self) -> bool {
        let kind = self.mode & 0o170000;
        [0o040000, 0o100000, 0o120000, 0o020000, 0o060000, 0o010000].contains(&kind)
            && (2..=1024).contains(&self.name_len)
    }
}

/// `h` holds at least 26 bytes.
fn old_binary(h: &[u8]) -> Header {
    let le = h[0] == 0xc7;
    let w = |i: usize| {
        let b = [h[i * 2], h[i * 2 + 1]];
        u64::from(if le { u16::from_le_bytes(b) } else { u16::from_be_bytes(b) })
    };
    Header {
        ino: (w(1), w(2)),
        mode: w(3) as u32,
        links: w(6),
        mtime: (w(8) << 16 | w(9)) as i64,
        name_len: w(10),
        size: w(11) << 16 | w(12),
        align: 2,
        header_len: 26,
    }
}

fn read_header(r: &mut dyn Read) -> io::Result<Header> {
    let mut m = [0u8; 6];
    r.read_exact(&mut m)?;
    match &m {
        b"070701" | b"070702" => {
            let mut h = [0u8; 104];
            r.read_exact(&mut h)?;
            let f = |i: usize| number(&h[i * 8..i * 8 + 8], 16);
            Ok(Header {
                ino: (f(7)? << 32 | f(8)?, f(0)?),
                mode: f(1)? as u32,
                links: f(4)?,
                mtime: f(5)? as i64,
                size: f(6)?,
                name_len: f(11)?,
                align: 4,
                header_len: 110,
            })
        }
        b"070707" => {
            let mut h = [0u8; 70];
            r.read_exact(&mut h)?;
            let f = |a: usize, n: usize| number(&h[a..a + n], 8);
            Ok(Header {
                ino: (f(0, 6)?, f(6, 6)?),
                mode: f(12, 6)? as u32,
                links: f(30, 6)?,
                mtime: f(42, 11)? as i64,
                name_len: f(53, 6)?,
                size: f(59, 11)?,
                align: 1,
                header_len: 76,
            })
        }
        _ => {
            let mut h = [0u8; 26];
            h[..6].copy_from_slice(&m);
            r.read_exact(&mut h[6..])?;
            match h[..2] {
                [0xc7, 0x71] | [0x71, 0xc7] => Ok(old_binary(&h)),
                _ => Err(damaged("bad CPIO header")),
            }
        }
    }
}

/// Walk the members of a CPIO stream.
pub(super) fn walk_stream(
    r: &mut dyn Read,
    method: &str,
    ctx: &ReadCtx,
    visit: &mut Visit,
) -> Result<()> {
    let broken = |e: io::Error| SzError::Broken(format!("Cannot read the CPIO archive: {e}"));
    // Hard links: "newc" stores the data with the last name only. Earlier
    // names wait here and are reported as copies of it.
    let mut waiting: HashMap<(u64, u64), Vec<Entry>> = HashMap::new();
    let flush = |list: Vec<Entry>, visit: &mut Visit| -> Result<bool> {
        for e in list {
            if !visit(e, &mut io::empty())? {
                return Ok(false);
            }
        }
        Ok(true)
    };
    loop {
        let h = read_header(r).map_err(broken)?;
        if h.name_len == 0 || h.name_len > MAX_NAME {
            return Err(broken(damaged("bad CPIO header")));
        }
        let pad = |n: u64| (h.align - n % h.align) % h.align;
        let mut raw = vec![0u8; h.name_len as usize];
        r.read_exact(&mut raw).map_err(broken)?;
        skip(r, pad(h.header_len + h.name_len)).map_err(broken)?;
        while raw.last() == Some(&0) {
            raw.pop();
        }
        if raw == TRAILER {
            break;
        }
        let kind = h.mode & 0o170000;
        let mut e = Entry::new(0, clean_name(&decode_name(&raw, false, ctx.encoding, ctx.auto_detect)));
        e.is_dir = kind == 0o040000;
        e.method = method.into();
        e.modified = local_time(h.mtime);
        e.attributes = Some(h.mode);
        e.host_os = Some("Unix".into());
        let mut left = h.size;
        if kind == 0o120000 {
            if h.size > MAX_NAME {
                return Err(broken(damaged("bad symbolic link")));
            }
            let mut target = vec![0u8; h.size as usize];
            r.read_exact(&mut target).map_err(broken)?;
            left = 0;
            e.extra.push(format!("-> {}", String::from_utf8_lossy(&target)));
        } else if !e.is_dir {
            e.size = h.size;
            e.packed = h.size;
        }
        // The root folder itself ("." in most package payloads).
        if !e.name.is_empty() {
            let regular = kind == 0o100000;
            if regular && h.links > 1 && h.size == 0 {
                waiting.entry(h.ino).or_default().push(e);
            } else {
                let twins = if regular && h.links > 1 { waiting.remove(&h.ino) } else { None };
                let name = e.name.clone();
                let mut data = Exact::new(&mut *r, left, None);
                let go = visit(e, &mut data)?;
                left = data.left();
                if !go {
                    return Ok(());
                }
                let twins = twins
                    .into_iter()
                    .flatten()
                    .map(|mut t| {
                        t.size = h.size;
                        t.extra.push(format!("= {name}"));
                        t
                    })
                    .collect();
                if !flush(twins, visit)? {
                    return Ok(());
                }
            }
        }
        skip(r, left + pad(h.size)).map_err(broken)?;
    }
    // Links whose data never came are empty files.
    for (_, list) in waiting {
        if !flush(list, visit)? {
            return Ok(());
        }
    }
    Ok(())
}

pub(super) fn walk(path: &Path, ctx: &ReadCtx, visit: &mut Visit) -> Result<()> {
    let mut r = Codec::Plain.decoder(super::open_source(path)?)?;
    walk_stream(&mut r, "Store", ctx, visit)
}
