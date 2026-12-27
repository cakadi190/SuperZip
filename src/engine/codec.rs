//! Stream decompressors shared by single-file archives, compressed TARs and
//! package payloads.

use std::io::{self, BufRead, BufReader, Read};

use super::members::{damaged, le32, le64};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Codec {
    Plain,
    Gzip,
    Bzip2,
    Xz,
    Zstd,
    /// The old `.lzma` format of LZMA Utils.
    Lzma,
    Lzip,
    /// Unix `compress` (`.Z`).
    Compress,
    Lz4,
    /// Has no signature: known by extension only.
    Brotli,
}

impl Codec {
    pub fn sniff(head: &[u8]) -> Option<Codec> {
        Some(match head {
            [0x1f, 0x8b, 0x08, ..] => Codec::Gzip,
            [b'B', b'Z', b'h', b'1'..=b'9', ..] => Codec::Bzip2,
            [0xfd, b'7', b'z', b'X', b'Z', 0, ..] => Codec::Xz,
            [0x28, 0xb5, 0x2f, 0xfd, ..] => Codec::Zstd,
            [b'L', b'Z', b'I', b'P', 1, ..] => Codec::Lzip,
            [0x1f, 0x9d, flags, ..] if (9..=16).contains(&(flags & 0x1f)) => Codec::Compress,
            [0x04, 0x22, 0x4d, 0x18, ..] => Codec::Lz4,
            _ => return None,
        })
    }

    /// The compressor by its usual name ("gzip", "xz", …).
    pub fn from_name(name: &str) -> Option<Codec> {
        Some(match name {
            "gzip" => Codec::Gzip,
            "bzip2" => Codec::Bzip2,
            "xz" => Codec::Xz,
            "zstd" => Codec::Zstd,
            "lzma" => Codec::Lzma,
            _ => return None,
        })
    }

    /// As shown in the Method column.
    pub fn label(self) -> &'static str {
        match self {
            Codec::Plain => "Store",
            Codec::Gzip => "Deflate (gzip)",
            Codec::Bzip2 => "BZip2",
            Codec::Xz => "LZMA2 (xz)",
            Codec::Zstd => "Zstandard",
            Codec::Lzma => "LZMA",
            Codec::Lzip => "LZMA (lzip)",
            Codec::Compress => "LZW",
            Codec::Lz4 => "LZ4",
            Codec::Brotli => "Brotli",
        }
    }

    pub fn decoder<'a, R: Read + 'a>(self, r: R) -> io::Result<Box<dyn Read + 'a>> {
        let r = BufReader::with_capacity(256 * 1024, r);
        Ok(match self {
            Codec::Plain => Box::new(r),
            Codec::Gzip => Box::new(flate2::bufread::MultiGzDecoder::new(r)),
            Codec::Bzip2 => Box::new(bzip2::bufread::MultiBzDecoder::new(r)),
            Codec::Xz => Box::new(xz2::bufread::XzDecoder::new_multi_decoder(r)),
            Codec::Zstd => Box::new(zstd::stream::read::Decoder::with_buffer(r)?),
            Codec::Lzma => Box::new(xz2::bufread::XzDecoder::new_stream(r, lzma_alone()?)),
            Codec::Lzip => Box::new(Lzip::new(r)),
            Codec::Compress => Box::new(Lzw::new(r)?),
            Codec::Lz4 => Box::new(Lz4::new(r)?),
            Codec::Brotli => Box::new(brotli::Decompressor::new(r, 64 * 1024)),
        })
    }
}

fn lzma_alone() -> io::Result<xz2::stream::Stream> {
    xz2::stream::Stream::new_lzma_decoder(u64::MAX).map_err(io::Error::from)
}

/// LZ4 frames, one after another. Each gets a decoder of its own: the one in
/// lz4_flex assumes the next frame has the same block size. It also takes the
/// end of a cut-off file for the end of the data, so that is checked here.
struct Lz4<R: BufRead> {
    frame: Option<lz4_flex::frame::FrameDecoder<Pushed<Watched<R>>>>,
    legacy: bool,
}

/// Remembers if a read came back empty.
struct Watched<R> {
    r: R,
    ended: bool,
}

impl<R: Read> Read for Watched<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.r.read(buf)?;
        self.ended |= n == 0 && !buf.is_empty();
        Ok(n)
    }
}

/// Four bytes that were read already, then the rest.
struct Pushed<R> {
    head: [u8; 4],
    left: usize,
    r: R,
}

impl<R> Pushed<R> {
    fn new(head: [u8; 4], r: R) -> Self {
        Self { head, left: 4, r }
    }
}

impl<R: Read> Read for Pushed<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 {
            return self.r.read(buf);
        }
        let n = buf.len().min(self.left);
        buf[..n].copy_from_slice(&self.head[4 - self.left..][..n]);
        self.left -= n;
        Ok(n)
    }
}

impl<R: BufRead> Lz4<R> {
    fn new(r: R) -> io::Result<Self> {
        let mut new = Self { frame: None, legacy: false };
        if !new.start(r)? {
            return Err(damaged("not a LZ4 file"));
        }
        Ok(new)
    }

    /// Go to the next frame; `false` when there is none.
    fn start(&mut self, mut r: R) -> io::Result<bool> {
        loop {
            let mut head = [0u8; 4];
            let mut got = 0;
            while got < 4 {
                match r.read(&mut head[got..]) {
                    Ok(0) => return Ok(false),
                    Ok(n) => got += n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(e),
                }
            }
            match le32(&head, 0) {
                0x184d_2204 | 0x184c_2102 => {}
                // Frames for the use of other programs.
                0x184d_2a50..=0x184d_2a5f => {
                    r.read_exact(&mut head)?;
                    let size = u64::from(le32(&head, 0));
                    io::copy(&mut (&mut r).take(size), &mut io::sink())?;
                    continue;
                }
                // Trailing data after the last frame.
                _ => return Ok(false),
            }
            self.legacy = head[0] == 0x02;
            let r = Watched { r, ended: false };
            self.frame = Some(lz4_flex::frame::FrameDecoder::new(Pushed::new(head, r)));
            return Ok(true);
        }
    }
}

impl<R: BufRead> Read for Lz4<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while let Some(frame) = &mut self.frame {
            let n = frame.read(buf)?;
            if n > 0 {
                return Ok(n);
            }
            let Some(inner) = self.frame.take().map(|f| f.into_inner().r) else { break };
            if inner.ended {
                // Only the legacy format has no end mark.
                return if self.legacy { Ok(0) } else { Err(io::ErrorKind::UnexpectedEof.into()) };
            }
            self.start(inner.r)?;
        }
        Ok(0)
    }
}

// ---------------------------------------------------------------------------
// lzip
// ---------------------------------------------------------------------------

/// `.lz`: members of raw LZMA1 with fixed parameters, each followed by a
/// CRC-32 and sizes. A raw stream is what the `.lzma` format holds after its
/// 13-byte header, so that header is put in front for liblzma.
struct Lzip<R: BufRead> {
    r: R,
    state: LzipState,
    crc: crc32fast::Hasher,
    size: u64,
    first: bool,
}

enum LzipState {
    Between,
    Member(xz2::stream::Stream),
    Done,
}

impl<R: BufRead> Lzip<R> {
    fn new(r: R) -> Self {
        Self {
            r,
            state: LzipState::Between,
            crc: crc32fast::Hasher::new(),
            size: 0,
            first: true,
        }
    }

    /// Read a member header; `None` when there are no more members.
    fn member(&mut self) -> io::Result<Option<xz2::stream::Stream>> {
        if self.r.fill_buf()?.is_empty() && !self.first {
            return Ok(None);
        }
        let mut head = [0u8; 6];
        if let Err(e) = self.r.read_exact(&mut head) {
            return if self.first { Err(e) } else { Ok(None) };
        }
        if &head[..4] != b"LZIP" {
            // Trailing data after the last member is allowed.
            return if self.first { Err(damaged("not a lzip file")) } else { Ok(None) };
        }
        if head[4] != 1 {
            return Err(damaged("unknown lzip version"));
        }
        let base = 1u32.checked_shl(u32::from(head[5] & 0x1f)).unwrap_or(0);
        let dict = base - (base / 16) * u32::from(head[5] >> 5);
        let mut lzma = [0xffu8; 13]; // unknown size, end marker used
        lzma[0] = 0x5d; // lc=3 lp=0 pb=2
        lzma[1..5].copy_from_slice(&dict.to_le_bytes());
        let mut body = lzma_alone()?;
        // Takes the header only; liblzma does nothing without room for output.
        body.process(&lzma, &mut [0; 1], xz2::stream::Action::Run)?;
        self.first = false;
        self.crc = crc32fast::Hasher::new();
        self.size = 0;
        Ok(Some(body))
    }
}

impl<R: BufRead> Read for Lzip<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        use xz2::stream::{Action, Status};
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            // An error below leaves the state at `Done`.
            match std::mem::replace(&mut self.state, LzipState::Done) {
                LzipState::Done => return Ok(0),
                LzipState::Between => match self.member()? {
                    Some(body) => self.state = LzipState::Member(body),
                    None => return Ok(0),
                },
                LzipState::Member(mut body) => {
                    let input = self.r.fill_buf()?;
                    if input.is_empty() {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                    let (had_in, had_out) = (body.total_in(), body.total_out());
                    let status = body.process(input, buf, Action::Run)?;
                    let used = (body.total_in() - had_in) as usize;
                    let n = (body.total_out() - had_out) as usize;
                    self.r.consume(used);
                    self.crc.update(&buf[..n]);
                    self.size += n as u64;
                    if matches!(status, Status::StreamEnd) {
                        let mut tail = [0u8; 20];
                        self.r.read_exact(&mut tail)?;
                        let crc = std::mem::take(&mut self.crc).finalize();
                        if le32(&tail, 0) != crc || le64(&tail, 4) != self.size {
                            return Err(damaged("CRC mismatch"));
                        }
                        self.state = LzipState::Between;
                    } else if used == 0 && n == 0 {
                        return Err(damaged("the data is damaged"));
                    } else {
                        self.state = LzipState::Member(body);
                    }
                    if n > 0 {
                        return Ok(n);
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// compress (.Z)
// ---------------------------------------------------------------------------

const LZW_CLEAR: u32 = 256;

/// LZW as written by Unix `compress`: codes grow from 9 bits up to a maximum
/// from the header, and are packed in groups of eight; a width change or a
/// table reset drops the rest of the group.
struct Lzw<R: Read> {
    r: R,
    max_bits: u32,
    /// The encoder may reset the table with code 256.
    block_mode: bool,
    bits: u32,
    prefix: Vec<u16>,
    suffix: Vec<u8>,
    free: u32,
    old: Option<u32>,
    first_char: u8,
    clear: bool,
    /// Eight codes of up to 16 bits, and room to read past the last one.
    group: [u8; 20],
    group_pos: u32,
    group_end: u32,
    /// Decoded bytes not handed out yet, in reverse order.
    pending: Vec<u8>,
}

impl<R: Read> Lzw<R> {
    fn new(mut r: R) -> io::Result<Self> {
        let mut head = [0u8; 3];
        r.read_exact(&mut head)?;
        let max_bits = u32::from(head[2] & 0x1f);
        if head[..2] != [0x1f, 0x9d] || !(9..=16).contains(&max_bits) {
            return Err(damaged("not a .Z file"));
        }
        let block_mode = head[2] & 0x80 != 0;
        Ok(Self {
            r,
            max_bits,
            block_mode,
            bits: 9,
            prefix: vec![0; 1 << max_bits],
            suffix: (0..1usize << max_bits).map(|i| i as u8).collect(),
            free: if block_mode { 257 } else { 256 },
            old: None,
            first_char: 0,
            clear: false,
            group: [0; 20],
            group_pos: 0,
            group_end: 0,
            pending: Vec::new(),
        })
    }

    fn max_code(&self) -> u32 {
        if self.bits == self.max_bits {
            1 << self.max_bits
        } else {
            (1 << self.bits) - 1
        }
    }

    fn code(&mut self) -> io::Result<Option<u32>> {
        let grow = self.free > self.max_code();
        if self.clear || grow || self.group_pos >= self.group_end {
            if grow {
                self.bits += 1;
            }
            if self.clear {
                self.bits = 9;
                self.clear = false;
            }
            let want = self.bits as usize;
            let mut got = 0;
            while got < want {
                match self.r.read(&mut self.group[got..want]) {
                    Ok(0) => break,
                    Ok(n) => got += n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(e),
                }
            }
            self.group_pos = 0;
            // Only whole codes count; the tail of the last group is padding.
            self.group_end = (got as u32 * 8).saturating_sub(self.bits - 1);
            if self.group_end == 0 {
                return Ok(None);
            }
        }
        let at = (self.group_pos / 8) as usize;
        let word = self.group.get(at..at + 4).map(|b| le32(b, 0)).unwrap_or(0);
        let code = word >> (self.group_pos % 8) & ((1 << self.bits) - 1);
        self.group_pos += self.bits;
        Ok(Some(code))
    }

    /// Decode one code into `pending`; `false` at the end of the data.
    fn step(&mut self) -> io::Result<bool> {
        let Some(mut code) = self.code()? else {
            return Ok(false);
        };
        if self.block_mode && code == LZW_CLEAR && self.old.is_some() {
            self.clear = true;
            // The next code adds a dummy entry at 256, which is never used.
            self.free = 256;
            match self.code()? {
                Some(c) => code = c,
                None => return Ok(false),
            }
        }
        let Some(old) = self.old else {
            if code > 255 {
                return Err(damaged("the data is damaged"));
            }
            self.first_char = code as u8;
            self.old = Some(code);
            self.pending.push(code as u8);
            return Ok(true);
        };
        let new_old = code;
        if code >= self.free {
            if code > self.free {
                return Err(damaged("the data is damaged"));
            }
            self.pending.push(self.first_char);
            code = old;
        }
        while code >= 256 {
            if self.pending.len() > self.prefix.len() {
                return Err(damaged("the data is damaged"));
            }
            self.pending.push(self.suffix[code as usize]);
            code = u32::from(self.prefix[code as usize]);
        }
        self.first_char = code as u8;
        self.pending.push(code as u8);
        if self.free < 1 << self.max_bits {
            self.prefix[self.free as usize] = old as u16;
            self.suffix[self.free as usize] = self.first_char;
            self.free += 1;
        }
        self.old = Some(new_old);
        Ok(true)
    }
}

impl<R: Read> Read for Lzw<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut n = 0;
        while n < buf.len() {
            match self.pending.pop() {
                Some(b) => {
                    buf[n] = b;
                    n += 1;
                }
                None => match self.step() {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(e) if n == 0 => return Err(e),
                    Err(_) => {
                        // Hand out what is good; the error comes back next.
                        self.group_pos = 0;
                        self.group_end = 0;
                        return Ok(n);
                    }
                },
            }
        }
        Ok(n)
    }
}

/// True when `block` is a valid TAR header (its checksum adds up).
pub fn is_tar_header(block: &[u8]) -> bool {
    if block.len() < 512 {
        return false;
    }
    let field = &block[148..156];
    let digits: String = field
        .iter()
        .map(|&b| b as char)
        .skip_while(|c| *c == ' ')
        .take_while(|c| ('0'..='7').contains(c))
        .collect();
    let Ok(want) = u32::from_str_radix(&digits, 8) else {
        return false;
    };
    let sum: u32 = block[..512]
        .iter()
        .enumerate()
        .map(|(i, &b)| if (148..156).contains(&i) { 32 } else { u32::from(b) })
        .sum();
    want == sum && block[0] != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A plain LZW encoder in `compress` format, enough to test the decoder
    /// with growing codes and a full table.
    fn compress(data: &[u8], max_bits: u32) -> Vec<u8> {
        use std::collections::HashMap;
        let mut out = vec![0x1f, 0x9d, 0x80 | max_bits as u8];
        let mut table: HashMap<(u32, u8), u32> = HashMap::new();
        let (mut free, mut bits) = (257u32, 9u32);
        let mut group: Vec<u32> = Vec::new();
        let flush = |group: &mut Vec<u32>, bits: u32, out: &mut Vec<u8>, pad: bool| {
            if group.is_empty() {
                return;
            }
            let mut bytes = vec![0u8; bits as usize];
            for (i, code) in group.iter().enumerate() {
                for b in 0..bits {
                    if code >> b & 1 != 0 {
                        let at = i as u32 * bits + b;
                        bytes[(at / 8) as usize] |= 1 << (at % 8);
                    }
                }
            }
            if !pad {
                bytes.truncate((group.len() as u32 * bits).div_ceil(8) as usize);
            }
            out.extend(bytes);
            group.clear();
        };
        let mut cur = u32::from(data[0]);
        let mut emit = |code: u32, free: u32, bits: &mut u32, last: bool| {
            group.push(code);
            let grow = *bits < max_bits && free > (1 << *bits) - 1;
            if group.len() == 8 || grow || last {
                flush(&mut group, *bits, &mut out, !last);
            }
            if grow {
                *bits += 1;
            }
        };
        for &c in &data[1..] {
            if let Some(&next) = table.get(&(cur, c)) {
                cur = next;
                continue;
            }
            // The decoder is one entry behind when it reads this code.
            emit(cur, free, &mut bits, false);
            if free < 1 << max_bits {
                table.insert((cur, c), free);
                free += 1;
            }
            cur = u32::from(c);
        }
        emit(cur, free, &mut bits, true);
        out
    }

    #[test]
    fn lzw_roundtrip() {
        let text: Vec<u8> = (0..60_000u32)
            .flat_map(|i| format!("{} ", i * i % 977).into_bytes())
            .collect();
        for bits in [12, 16] {
            let z = compress(&text, bits);
            assert_eq!(Codec::sniff(&z), Some(Codec::Compress));
            let mut out = Vec::new();
            Codec::Compress.decoder(z.as_slice()).unwrap().read_to_end(&mut out).unwrap();
            assert!(out == text, "{bits}-bit LZW");
        }
    }

    /// An lzip member around a raw LZMA stream from liblzma's `.lzma` writer.
    fn lzip(data: &[u8]) -> Vec<u8> {
        let mut opts = xz2::stream::LzmaOptions::new_preset(6).unwrap();
        opts.dict_size(1 << 20);
        let enc = xz2::stream::Stream::new_lzma_encoder(&opts).unwrap();
        let mut lzma = Vec::new();
        xz2::read::XzEncoder::new_stream(data, enc).read_to_end(&mut lzma).unwrap();
        let mut out = b"LZIP\x01\x14".to_vec();
        out.extend(&lzma[13..]);
        out.extend(crc32fast::hash(data).to_le_bytes());
        out.extend((data.len() as u64).to_le_bytes());
        let member = out.len() as u64 + 8;
        out.extend(member.to_le_bytes());
        out
    }

    fn unpack(codec: Codec, z: &[u8]) -> io::Result<Vec<u8>> {
        assert_eq!(Codec::sniff(z), Some(codec));
        // A tiny buffer, so every state is entered in the middle.
        let r = BufReader::with_capacity(7, z);
        let mut out = Vec::new();
        codec.decoder(r)?.read_to_end(&mut out).map(|_| out)
    }

    #[test]
    fn lzip_members_and_trailing_data() {
        let text = b"lzip lzip lzip hooray ".repeat(5000);
        let mut z = lzip(&text);
        z.extend(lzip(b"second member"));
        let want = [text.as_slice(), b"second member"].concat();
        assert!(unpack(Codec::Lzip, &z).unwrap() == want);
        z.extend(b"trailing data that is not a member");
        assert!(unpack(Codec::Lzip, &z).unwrap() == want);
        assert!(unpack(Codec::Lzip, &z[..60]).is_err(), "cut off");
        let crc = lzip(&text).len() - 20;
        let mut bad = lzip(&text);
        bad[crc] ^= 1;
        assert!(unpack(Codec::Lzip, &bad).is_err(), "wrong checksum");
    }

    #[test]
    fn lz4_frames() {
        use std::io::Write;
        let text = b"lz4 lz4 lz4 fast ".repeat(9000);
        let frame = |data: &[u8]| {
            let mut e = lz4_flex::frame::FrameEncoder::new(Vec::new());
            e.write_all(data).unwrap();
            e.finish().unwrap()
        };
        let mut z = frame(&text);
        z.extend(frame(b"more"));
        assert!(unpack(Codec::Lz4, &z).unwrap() == [text.as_slice(), b"more"].concat());
        z.extend([0x50, 0x2a, 0x4d, 0x18, 3, 0, 0, 0, 1, 2, 3]);
        z.extend(frame(b"last"));
        assert!(unpack(Codec::Lz4, &z).unwrap() == [text.as_slice(), b"morelast"].concat());
        // Wherever the file is cut, inside a frame that must not go unnoticed.
        let one = frame(&text);
        for cut in (5..one.len()).step_by(97).chain([one.len() - 4]) {
            assert!(unpack(Codec::Lz4, &one[..cut]).is_err(), "cut off at {cut}");
        }
    }

    #[test]
    fn tar_headers() {
        let mut h = tar::Header::new_ustar();
        h.set_path("a.txt").unwrap();
        h.set_size(3);
        h.set_cksum();
        assert!(is_tar_header(h.as_bytes()));
        assert!(!is_tar_header(&[0u8; 512]));
        assert!(!is_tar_header(&[b'7'; 512]));
    }
}
