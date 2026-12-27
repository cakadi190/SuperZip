//! ARJ archives: stored, methods 1 to 3 (LZ77 + Huffman) and 4 ("fastest").

use std::io::{self, BufRead, BufReader, Read};
use std::path::Path;

use delharc::decode::{Decoder, Lh7Decoder};

use super::members::{clean_name, damaged, dos_time, le16, le32, skip, Exact, Visit};
use super::text::decode_name;
use super::{ReadCtx, Result};
use crate::model::Entry;
use crate::SzError;

/// Largest basic header the format allows.
const MAX_HEADER: usize = 2600;

/// `60 EA`, a plausible size and a main header (type 2).
pub fn is_arj(head: &[u8]) -> bool {
    head.len() >= 11
        && head[..2] == [0x60, 0xea]
        && (30..=MAX_HEADER).contains(&(le16(head, 2) as usize))
        && head[10] == 2
}

/// The next basic header, `None` at the end mark. Extended headers after it
/// are skipped.
fn header(r: &mut dyn Read) -> io::Result<Option<Vec<u8>>> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    if b[..2] != [0x60, 0xea] {
        return Err(damaged("bad header"));
    }
    let size = le16(&b, 2) as usize;
    if size == 0 {
        return Ok(None);
    }
    if !(30..=MAX_HEADER).contains(&size) {
        return Err(damaged("bad header size"));
    }
    let mut h = vec![0u8; size + 4];
    r.read_exact(&mut h)?;
    if crc32fast::hash(&h[..size]) != le32(&h, size) {
        return Err(damaged("bad header checksum"));
    }
    h.truncate(size);
    loop {
        let mut n = [0u8; 2];
        r.read_exact(&mut n)?;
        match le16(&n, 0) {
            0 => return Ok(Some(h)),
            n => skip(r, u64::from(n) + 4)?,
        }
    }
}

pub(super) fn walk(path: &Path, ctx: &ReadCtx, visit: &mut Visit) -> Result<()> {
    let broken = |e: io::Error| SzError::Broken(format!("Cannot read the ARJ archive: {e}"));
    let mut r = BufReader::with_capacity(256 * 1024, super::open_source(path)?);
    header(&mut r).map_err(broken)?; // the archive itself
    while let Some(h) = header(&mut r).map_err(broken)? {
        let (flags, method, kind, host) = (h[4], h[5], h[6], h[3]);
        let (packed, size) = (u64::from(le32(&h, 12)), u64::from(le32(&h, 16)));
        let names = h.get(h[0] as usize..).unwrap_or_default();
        let raw = names.split(|&b| b == 0).next().unwrap_or_default();
        let mut body = (&mut r).take(packed);
        // 0 binary, 1 text, 3 folder; comments and volume labels are not files.
        if matches!(kind, 0 | 1 | 3) {
            let name = decode_name(raw, false, ctx.encoding, ctx.auto_detect);
            let mut e = Entry::new(0, clean_name(&name));
            e.is_dir = kind == 3;
            e.size = size;
            e.packed = packed;
            e.modified = dos_time(le16(&h, 10), le16(&h, 8));
            e.crc = (!e.is_dir).then(|| le32(&h, 20));
            e.encrypted = flags & 1 != 0;
            if e.encrypted {
                e.enc_method = Some("ARJ".into());
            }
            e.method = match method {
                0 => "Store".into(),
                1..=4 => format!("ARJ {method}"),
                _ => format!("ARJ {method} (unknown)"),
            };
            if host == 2 {
                e.host_os = Some("Unix".into());
            }
            let unsupported = |m: &str| -> Box<dyn Read> { Box::new(Unsupported(m.into())) };
            let crc = le32(&h, 20);
            let mut data: Box<dyn Read + '_> = if e.is_dir {
                Box::new(io::empty())
            } else if e.encrypted {
                unsupported("encrypted ARJ files are not supported")
            } else if flags & 4 != 0 || flags & 8 != 0 {
                unsupported("it is spread over several ARJ volumes")
            } else {
                match method {
                    0 => Box::new(Exact::new(&mut body, size, Some(crc))),
                    1..=3 => Box::new(Exact::new(
                        Lazy::new(Lzh { d: None, r: Some(&mut body) }),
                        size,
                        Some(crc),
                    )),
                    4 => Box::new(Exact::new(Fastest::new(&mut body), size, Some(crc))),
                    _ => unsupported("unknown ARJ compression method"),
                }
            };
            if !visit(e, &mut data)? {
                return Ok(());
            }
        }
        let left = body.limit();
        skip(&mut r, left).map_err(broken)?;
    }
    Ok(())
}

struct Unsupported(String);

impl Read for Unsupported {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::Error::new(io::ErrorKind::Unsupported, self.0.clone()))
    }
}

/// ARJ's main methods are LZH `-lh7-` streams with a smaller window. The
/// decoder reads ahead on creation, so it is made on the first read: listing
/// must not touch the data.
struct Lzh<R: Read> {
    d: Option<Lh7Decoder<R>>,
    r: Option<R>,
}

/// The LZH decoder wants whole blocks; this hands them out in any size.
struct Lazy<R: Read> {
    src: Lzh<R>,
    buf: Vec<u8>,
    pos: usize,
}

impl<R: Read> Lazy<R> {
    fn new(src: Lzh<R>) -> Self {
        Self { src, buf: Vec::new(), pos: 0 }
    }
}

impl<R: Read> Read for Lazy<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(r) = self.src.r.take() {
            self.src.d = Some(Lh7Decoder::new(r));
        }
        let Some(d) = self.src.d.as_mut() else { return Ok(0) };
        let _ = (&self.buf, self.pos);
        // `Exact` never asks for more than the file's size, so the decoder
        // is not driven past the end of its data.
        d.fill_buffer(buf).map_err(|e| damaged(e.to_string()))?;
        Ok(buf.len())
    }
}

/// Method 4: literals and matches in a simple prefix code, no Huffman.
struct Fastest<R> {
    bits: Bits<R>,
    window: Vec<u8>,
    pos: usize,
    /// Rest of the current match.
    copy: usize,
    dist: usize,
}

const FAST_WINDOW: usize = 32 * 1024;

struct Bits<R> {
    r: R,
    acc: u32,
    n: u32,
    /// Bytes invented after the end of the input.
    over: u32,
}

impl<R: BufRead> Bits<R> {
    fn get(&mut self, n: u32) -> io::Result<u32> {
        while self.n < n {
            let b = match self.r.fill_buf()?.first() {
                Some(&b) => {
                    self.r.consume(1);
                    b
                }
                None => {
                    self.over += 1;
                    if self.over > 4 {
                        return Err(damaged("the data ends too early"));
                    }
                    0
                }
            };
            self.acc = self.acc << 8 | u32::from(b);
            self.n += 8;
        }
        self.n -= n;
        Ok(self.acc >> self.n & ((1u32 << n) - 1))
    }

    /// A run of 1 bits picks how many value bits follow, from `lo` to `hi`.
    fn staged(&mut self, lo: u32, hi: u32) -> io::Result<u32> {
        let (mut base, mut width) = (0, lo);
        while width < hi && self.get(1)? == 1 {
            base += 1 << width;
            width += 1;
        }
        Ok(base + if width > 0 { self.get(width)? } else { 0 })
    }
}

impl<R: BufRead> Fastest<R> {
    fn new(r: R) -> Self {
        Self {
            bits: Bits { r, acc: 0, n: 0, over: 0 },
            window: vec![0; FAST_WINDOW],
            pos: 0,
            copy: 0,
            dist: 0,
        }
    }

    fn put(&mut self, b: u8) -> u8 {
        self.window[self.pos % FAST_WINDOW] = b;
        self.pos += 1;
        b
    }
}

impl<R: BufRead> Read for Fastest<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        for (i, out) in buf.iter_mut().enumerate() {
            if self.copy == 0 {
                let step = self.bits.staged(0, 7).and_then(|len| {
                    if len == 0 {
                        return Ok((0, self.bits.get(8)?));
                    }
                    Ok((len as usize + 2, self.bits.staged(9, 13)?))
                });
                match step {
                    Ok((0, byte)) => {
                        *out = self.put(byte as u8);
                        continue;
                    }
                    Ok((len, dist)) => {
                        self.dist = dist as usize + 1;
                        if self.dist > self.pos {
                            return Err(damaged("the data is damaged"));
                        }
                        self.copy = len;
                    }
                    Err(e) if i == 0 => return Err(e),
                    Err(_) => return Ok(i),
                }
            }
            let b = self.window[(self.pos - self.dist) % FAST_WINDOW];
            *out = self.put(b);
            self.copy -= 1;
        }
        Ok(buf.len())
    }
}
