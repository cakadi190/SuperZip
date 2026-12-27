//! Microsoft Cabinet (CAB) reading, also for cabinets inside MSI packages
//! and self-extracting programs.
//!
//! Files in a cabinet folder form one compressed stream. It is unpacked once
//! from start to end, however many files are taken from it.

use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

use miniz_oxide::inflate::core as inflate;
use miniz_oxide::inflate::TINFLStatus;

use super::members::{damaged, dos_time, le16, le32, Visit};
use super::text::decode_name;
use super::{ReadCtx, Result};
use crate::model::Entry;
use crate::SzError;

const BLOCK: usize = 32 * 1024;

pub(super) struct CabFile {
    pub name: String,
    pub size: u64,
    pub modified: Option<chrono::DateTime<chrono::Local>>,
    pub attributes: u32,
    offset: u64,
    /// `None`: the file continues in or from another cabinet of a set.
    folder: Option<usize>,
}

struct Folder {
    offset: u64,
    blocks: u16,
    method: u16,
}

pub(super) struct Cabinet<R> {
    r: R,
    pub files: Vec<CabFile>,
    folders: Vec<Folder>,
    block_reserve: usize,
}

fn read_vec<R: Read>(r: &mut R, n: usize) -> io::Result<Vec<u8>> {
    let mut v = vec![0u8; n];
    r.read_exact(&mut v)?;
    Ok(v)
}

fn read_sz<R: Read>(r: &mut R) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let mut b = [0u8];
        r.read_exact(&mut b)?;
        if b[0] == 0 {
            return Ok(out);
        }
        if out.len() > 1024 {
            return Err(damaged("a name in the cabinet is too long"));
        }
        out.push(b[0]);
    }
}

impl<R: Read + Seek> Cabinet<R> {
    pub(super) fn open(r: R, ctx: &ReadCtx) -> io::Result<Self> {
        let mut r = io::BufReader::with_capacity(64 * 1024, r);
        let head = read_vec(&mut r, 36)?;
        if &head[..4] != b"MSCF" {
            return Err(damaged("not a cabinet"));
        }
        let files_at = le32(&head, 16);
        let (n_folders, n_files, flags) = (le16(&head, 26), le16(&head, 28), le16(&head, 30));
        let (mut folder_reserve, mut block_reserve) = (0usize, 0usize);
        if flags & 4 != 0 {
            let sizes = read_vec(&mut r, 4)?;
            folder_reserve = sizes[2] as usize;
            block_reserve = sizes[3] as usize;
            read_vec(&mut r, le16(&sizes, 0) as usize)?;
        }
        // Names of the previous and next cabinet and disk.
        for bit in [1, 2] {
            if flags & bit != 0 {
                read_sz(&mut r)?;
                read_sz(&mut r)?;
            }
        }
        let mut folders = Vec::with_capacity(n_folders as usize);
        for _ in 0..n_folders {
            let f = read_vec(&mut r, 8 + folder_reserve)?;
            folders.push(Folder {
                offset: le32(&f, 0).into(),
                blocks: le16(&f, 4),
                method: le16(&f, 6),
            });
        }
        r.seek(SeekFrom::Start(files_at.into()))?;
        let mut files = Vec::with_capacity(n_files as usize);
        for _ in 0..n_files {
            let f = read_vec(&mut r, 16)?;
            let raw = read_sz(&mut r)?;
            let attributes = le16(&f, 14);
            files.push(CabFile {
                name: decode_name(&raw, attributes & 0x80 != 0, ctx.encoding, ctx.auto_detect),
                size: le32(&f, 0).into(),
                offset: le32(&f, 4).into(),
                folder: Some(le16(&f, 8) as usize).filter(|&i| i < folders.len()),
                modified: dos_time(le16(&f, 10), le16(&f, 12)),
                attributes: u32::from(attributes & 0x27),
            });
        }
        Ok(Self {
            r: r.into_inner(),
            files,
            folders,
            block_reserve,
        })
    }

    pub(super) fn method(&self, f: &CabFile) -> &'static str {
        match f.folder.map(|i| self.folders[i].method & 15) {
            Some(0) => "Store",
            Some(1) => "Deflate",
            Some(2) => "Quantum",
            Some(3) => "LZX",
            _ => "",
        }
    }

    /// Visit the files folder by folder with a reader for each.
    pub(super) fn walk(
        mut self,
        visit: &mut dyn FnMut(&CabFile, &'static str, &mut dyn Read) -> Result<bool>,
    ) -> Result<()> {
        let mut files = std::mem::take(&mut self.files);
        files.sort_by_key(|f| (f.folder.unwrap_or(usize::MAX), f.offset));
        let mut at = 0;
        while at < files.len() {
            let folder = files[at].folder;
            let end = at + files[at..].iter().take_while(|f| f.folder == folder).count();
            let method = self.method(&files[at]);
            let mut stream = match folder {
                Some(i) => Some(FolderStream::new(&mut self.r, &self.folders[i], self.block_reserve)),
                None => None,
            };
            for f in &files[at..end] {
                let mut reader = FileReader {
                    stream: stream.as_mut(),
                    next: f.offset,
                    left: f.size,
                };
                if !visit(f, method, &mut reader)? {
                    return Ok(());
                }
            }
            at = end;
        }
        Ok(())
    }
}

enum Unpacker {
    Store,
    MsZip,
    Lzx(Box<lzxd::Lzxd>),
    Unsupported(&'static str),
}

/// The unpacked data of one folder, read forwards.
struct FolderStream<'a, R> {
    r: &'a mut R,
    first: u64,
    method: u16,
    blocks: u16,
    reserve: usize,
    // -- position --
    file_pos: u64,
    blocks_left: u16,
    unpacker: Unpacker,
    /// Previous block (the MSZIP dictionary) followed by the current one.
    buf: Vec<u8>,
    /// Where the current block starts in `buf`.
    cur: usize,
    /// Offset of the current block in the unpacked folder.
    start: u64,
    failed: Option<String>,
}

impl<'a, R: Read + Seek> FolderStream<'a, R> {
    fn new(r: &'a mut R, f: &Folder, reserve: usize) -> Self {
        let mut s = Self {
            r,
            first: f.offset,
            method: f.method,
            blocks: f.blocks,
            reserve,
            file_pos: 0,
            blocks_left: 0,
            unpacker: Unpacker::Store,
            buf: Vec::new(),
            cur: 0,
            start: 0,
            failed: None,
        };
        s.rewind();
        s
    }

    fn rewind(&mut self) {
        self.file_pos = self.first;
        self.blocks_left = self.blocks;
        self.buf.clear();
        self.cur = 0;
        self.start = 0;
        self.failed = None;
        self.unpacker = match self.method & 15 {
            0 => Unpacker::Store,
            1 => Unpacker::MsZip,
            2 => Unpacker::Unsupported("Quantum compression is not supported"),
            3 => {
                use lzxd::WindowSize as W;
                let size = match self.method >> 8 & 31 {
                    15 => W::KB32,
                    16 => W::KB64,
                    17 => W::KB128,
                    18 => W::KB256,
                    19 => W::KB512,
                    20 => W::MB1,
                    21 => W::MB2,
                    _ => W::KB32,
                };
                Unpacker::Lzx(Box::new(lzxd::Lzxd::new(size)))
            }
            _ => Unpacker::Unsupported("unknown cabinet compression method"),
        };
    }

    fn end(&self) -> u64 {
        self.start + (self.buf.len() - self.cur) as u64
    }

    fn next_block(&mut self) -> io::Result<()> {
        if let Some(m) = &self.failed {
            return Err(damaged(m.clone()));
        }
        let r = self.load_block();
        if let Err(e) = &r {
            if e.kind() != io::ErrorKind::Unsupported {
                self.failed = Some(e.to_string());
            }
        }
        r
    }

    fn load_block(&mut self) -> io::Result<()> {
        if let Unpacker::Unsupported(m) = self.unpacker {
            return Err(io::Error::new(io::ErrorKind::Unsupported, m));
        }
        if self.blocks_left == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the data ends too early"));
        }
        self.start = self.end();
        self.r.seek(SeekFrom::Start(self.file_pos))?;
        let head = read_vec(self.r, 8 + self.reserve)?;
        let (sum, packed, size) = (le32(&head, 0), le16(&head, 4) as usize, le16(&head, 6) as usize);
        let data = read_vec(self.r, packed)?;
        self.file_pos += (head.len() + packed) as u64;
        self.blocks_left -= 1;
        if size == 0 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "it continues in another cabinet of the set",
            ));
        }
        if sum != 0 && checksum(&head[4..], checksum(&data, 0)) != sum {
            return Err(damaged("checksum mismatch"));
        }
        // Keep up to 32 KB of history in front of the new block.
        let keep = (self.buf.len()).min(BLOCK);
        self.buf.drain(..self.buf.len() - keep);
        self.cur = keep;
        match &mut self.unpacker {
            Unpacker::Store => self.buf.extend_from_slice(&data),
            Unpacker::MsZip => {
                let body = data
                    .strip_prefix(b"CK")
                    .ok_or_else(|| damaged("bad MSZIP block"))?;
                self.buf.resize(keep + size, 0);
                let (status, _, n) = inflate::decompress(
                    &mut inflate::DecompressorOxide::new(),
                    body,
                    &mut self.buf,
                    keep,
                    inflate::inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF,
                );
                if status != TINFLStatus::Done || n != size {
                    self.buf.truncate(keep);
                    return Err(damaged("bad MSZIP block"));
                }
            }
            Unpacker::Lzx(lzx) => {
                let out = lzx
                    .decompress_next(&data, size)
                    .map_err(|e| damaged(format!("bad LZX block ({e})")))?;
                self.buf.extend_from_slice(out);
            }
            Unpacker::Unsupported(_) => {}
        }
        Ok(())
    }

    fn read_at(&mut self, pos: u64, buf: &mut [u8]) -> io::Result<usize> {
        if pos < self.start {
            self.rewind();
        }
        while pos >= self.end() {
            self.next_block()?;
        }
        let from = self.cur + (pos - self.start) as usize;
        let n = buf.len().min(self.buf.len() - from);
        buf[..n].copy_from_slice(&self.buf[from..from + n]);
        Ok(n)
    }
}

struct FileReader<'s, 'a, R> {
    stream: Option<&'s mut FolderStream<'a, R>>,
    next: u64,
    left: u64,
}

impl<R: Read + Seek> Read for FileReader<'_, '_, R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.left == 0 {
            return Ok(0);
        }
        let Some(stream) = self.stream.as_mut() else {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "it is spread over several cabinets",
            ));
        };
        let room = buf.len().min(self.left as usize);
        let n = stream.read_at(self.next, &mut buf[..room])?;
        self.next += n as u64;
        self.left -= n as u64;
        Ok(n)
    }
}

/// CFDATA checksum: XOR of little-endian words, the tail bytes reversed.
fn checksum(data: &[u8], seed: u32) -> u32 {
    let words = data.chunks_exact(4);
    let tail = words.remainder().iter().fold(0u32, |a, &b| a << 8 | u32::from(b));
    words.fold(seed, |a, w| a ^ le32(w, 0)) ^ tail
}

pub(super) fn walk(path: &Path, ctx: &ReadCtx, visit: &mut Visit) -> Result<()> {
    let broken = |e: io::Error| SzError::Broken(format!("Cannot read the cabinet: {e}"));
    let cabinet = Cabinet::open(super::open_source(path)?, ctx).map_err(broken)?;
    cabinet.walk(&mut |f, method, reader| {
        let mut e = Entry::new(0, f.name.replace('\\', "/"));
        e.size = f.size;
        e.method = method.into();
        e.modified = f.modified;
        e.attributes = Some(f.attributes).filter(|&a| a != 0);
        visit(e, reader)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn many_blocks_in_one_folder() {
        // Two files over several 32 KB blocks, so later blocks need the
        // dictionary, and files start in the middle of a block.
        let a: Vec<u8> = (0..90_000u32).flat_map(|i| (i % 7919).to_le_bytes()).collect();
        let b = b"tail".repeat(5000);
        for method in [cab::CompressionType::MsZip, cab::CompressionType::None] {
            let mut builder = cab::CabinetBuilder::new();
            let folder = builder.add_folder(method);
            folder.add_file("dir\\a.bin");
            folder.add_file("b.txt");
            let mut w = builder.build(io::Cursor::new(Vec::new())).unwrap();
            while let Some(mut f) = w.next_file().unwrap() {
                let data = if f.file_name() == "b.txt" { &b } else { &a };
                f.write_all(data).unwrap();
            }
            let bytes = w.finish().unwrap().into_inner();
            let open = || Cabinet::open(io::Cursor::new(bytes.clone()), &ReadCtx::default()).unwrap();
            let mut seen = Vec::new();
            open()
                .walk(&mut |f, _, r| {
                    let mut v = Vec::new();
                    r.read_to_end(&mut v)?;
                    assert!(v == if f.name == "b.txt" { b.clone() } else { a.clone() });
                    seen.push(f.name.clone());
                    Ok(true)
                })
                .unwrap();
            assert_eq!(seen, ["dir\\a.bin", "b.txt"]);
        }
    }

    #[test]
    fn checksum_tail() {
        assert_eq!(checksum(&[1, 2, 3, 4, 5, 6, 7], 0), 0x04030201 ^ 0x00050607);
    }
}
