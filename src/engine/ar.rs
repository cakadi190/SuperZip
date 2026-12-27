//! Unix `ar` archives (`.a`, `.lib`) and Debian packages, which are an `ar`
//! holding two compressed TARs. A package is shown as the files it installs
//! plus a `DEBIAN` folder with its control files, as `dpkg-deb -R` unpacks it.

use std::io::{self, Read};
use std::path::Path;

use super::codec::Codec;
use super::members::{clean_name, damaged, local_time, skip, Exact, Visit};
use super::text::decode_name;
use super::{tar_backend, ReadCtx, Result};
use crate::model::Entry;
use crate::SzError;

pub const MAGIC: &[u8] = b"!<arch>\n";

/// A Debian package starts with a member called "debian-binary".
pub fn is_deb(head: &[u8]) -> bool {
    head.starts_with(MAGIC) && head[MAGIC.len()..].starts_with(b"debian-binary")
}

pub(super) fn walk(path: &Path, ctx: &ReadCtx, visit: &mut Visit) -> Result<()> {
    let broken = |e: io::Error| SzError::Broken(format!("Cannot read the package: {e}"));
    let mut r = Codec::Plain.decoder(super::open_source(path)?)?;
    let mut magic = [0u8; 8];
    r.read_exact(&mut magic).map_err(broken)?;
    if magic != MAGIC {
        return Err(broken(damaged("bad signature")));
    }
    let mut deb = false;
    // GNU long names, referenced as "/offset".
    let mut long_names: Vec<u8> = Vec::new();
    loop {
        let mut h = [0u8; 60];
        match r.read(&mut h[..1]).map_err(broken)? {
            0 => return Ok(()),
            _ => r.read_exact(&mut h[1..]).map_err(broken)?,
        }
        if &h[58..] != b"`\n" {
            return Err(broken(damaged("bad member header")));
        }
        let field = |a: usize, b: usize| String::from_utf8_lossy(&h[a..b]).trim().to_string();
        let size: u64 = field(48, 58).parse().map_err(|_| broken(damaged("bad member size")))?;
        let mut left = size;
        let raw = field(0, 16);
        let mut name = if let Some(n) = raw.strip_prefix("#1/").and_then(|n| n.parse::<u64>().ok()) {
            // BSD: the name comes first in the data.
            let n = n.min(size).min(64 * 1024);
            let mut b = vec![0u8; n as usize];
            r.read_exact(&mut b).map_err(broken)?;
            left -= n;
            while b.last() == Some(&0) {
                b.pop();
            }
            decode_name(&b, false, ctx.encoding, ctx.auto_detect)
        } else if raw == "//" {
            let mut b = vec![0u8; size.min(16 * 1024 * 1024) as usize];
            r.read_exact(&mut b).map_err(broken)?;
            left -= b.len() as u64;
            long_names = b;
            String::new()
        } else if raw == "/" || raw == "/SYM64/" || raw.starts_with("__.SYMDEF") {
            String::new() // symbol index
        } else if let Some(at) = raw.strip_prefix('/').and_then(|n| n.parse::<usize>().ok()) {
            let rest = long_names.get(at..).unwrap_or_default();
            let end = rest.iter().position(|&b| b == b'\n' || b == 0).unwrap_or(rest.len());
            decode_name(&rest[..end], false, ctx.encoding, ctx.auto_detect)
        } else {
            raw
        };
        if let Some(n) = name.strip_suffix('/') {
            name = n.to_string();
        }

        if name == "debian-binary" {
            deb = true;
        } else if deb && (name.starts_with("control.tar") || name.starts_with("data.tar")) {
            let prefix = if name.starts_with("control") { "DEBIAN/" } else { "" };
            let mut data = Exact::new(&mut *r, left, None);
            let codec = codec_of(&name);
            let done = {
                let tar = codec.decoder(&mut data).map_err(broken)?;
                tar_backend::walk_stream(tar, prefix, codec.label(), ctx, visit)?
            };
            if done {
                return Ok(());
            }
            left = data.left();
        } else if !name.is_empty() {
            let mut e = Entry::new(0, clean_name(&name));
            e.size = left;
            e.packed = left;
            e.method = "Store".into();
            e.modified = field(16, 28).parse().ok().filter(|&t| t > 0).and_then(local_time);
            e.attributes = u32::from_str_radix(&field(40, 48), 8).ok();
            e.host_os = Some("Unix".into());
            let mut data = Exact::new(&mut *r, left, None);
            if !visit(e, &mut data)? {
                return Ok(());
            }
            left = data.left();
        }
        // Members start on even offsets; the last one may lack the padding.
        skip(&mut *r, left).map_err(broken)?;
        if size % 2 == 1 {
            let _ = r.read(&mut [0u8]).map_err(broken)?;
        }
    }
}

fn codec_of(name: &str) -> Codec {
    match name.rsplit('.').next().unwrap_or("") {
        "gz" => Codec::Gzip,
        "bz2" => Codec::Bzip2,
        "xz" => Codec::Xz,
        "zst" => Codec::Zstd,
        "lzma" => Codec::Lzma,
        _ => Codec::Plain,
    }
}
