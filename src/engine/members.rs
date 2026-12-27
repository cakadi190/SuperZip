//! Shared driver for formats that are read front to back.
//!
//! Such a backend only has to provide a [`Walk`]: visit every member in
//! order with a reader for its data. Listing, extracting, testing and
//! previewing are the same for all of them and live here. The reader is
//! lazy, so listing never unpacks anything.

use std::collections::HashMap;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use super::{
    ar, arj, cab, cpio, iso, msi, rpm, save_dir, save_file, settle, stream, tar_backend,
    ArchiveInfo, ExtractPlan, Job, ReadCtx, Result, Stats,
};
use crate::format::Format;
use crate::model::Entry;
use crate::SzError;

/// Called for each member; return `false` to stop early.
pub(super) type Visit<'a> = dyn FnMut(Entry, &mut dyn Read) -> Result<bool> + 'a;
pub(super) type Walk = dyn Fn(&Path, &ReadCtx, &mut Visit) -> Result<()>;

pub(super) fn walker(format: Format) -> Option<Box<Walk>> {
    Some(match format {
        Format::Cab => Box::new(cab::walk),
        Format::Msi => Box::new(msi::walk),
        Format::Iso => Box::new(iso::walk),
        Format::Ar | Format::Deb => Box::new(ar::walk),
        Format::Rpm => Box::new(rpm::walk),
        Format::Cpio => Box::new(cpio::walk),
        Format::Arj => Box::new(arj::walk),
        f if f.is_single_stream() => Box::new(move |p, _, v| stream::walk(p, f, v)),
        f if f == Format::Tar || f.is_tar_wrapped() => {
            Box::new(move |p, ctx, v| tar_backend::walk(p, f, ctx, v))
        }
        _ => return None,
    })
}

/// Damage found after some members were read is a note, not a failure.
fn absorb(r: Result<()>, seen: bool, warnings: &mut Vec<String>) -> Result<()> {
    match r {
        Err(SzError::Broken(m)) if seen => {
            warnings.push(m);
            Ok(())
        }
        other => other,
    }
}

pub(super) fn list(walk: &Walk, path: &Path, ctx: &ReadCtx) -> Result<(Vec<Entry>, Vec<String>)> {
    let mut entries: Vec<Entry> = Vec::new();
    let r = walk(path, ctx, &mut |mut e, _| {
        e.index = entries.len();
        entries.push(e);
        Ok(true)
    });
    let mut warnings = Vec::new();
    absorb(r, !entries.is_empty(), &mut warnings)?;
    if entries.iter().any(|e| copy_target(e).is_some()) {
        // Show links with the size they take once extracted.
        let sizes: HashMap<String, u64> = entries.iter().map(|e| (e.name.clone(), e.size)).collect();
        for e in entries.iter_mut().filter(|e| e.size == 0) {
            e.size = copy_target(e).and_then(|t| sizes.get(t)).copied().unwrap_or(0);
        }
    }
    Ok((entries, warnings))
}

pub(super) fn extract(walk: &Walk, info: &ArchiveInfo, plan: &ExtractPlan, job: &Job) -> Result<Stats> {
    let mut ctx = info.ctx.clone();
    if plan.password.is_some() {
        ctx.password = plan.password.clone();
    }
    let mut stats = Stats::default();
    let mut copies = Copies::new(info);
    let mut left = plan.selected_entries(info).len();
    if left == 0 {
        return Ok(stats);
    }
    let r = walk(&info.path, &ctx, &mut |e, reader| {
        job.check()?;
        if !plan.selects(&e.name) {
            return Ok(true);
        }
        left = left.saturating_sub(1);
        job.file_started(&e.name, e.size);
        let mtime = e.modified.map(|d| d.timestamp());
        if e.is_dir {
            save_dir(job, &plan.dest, &e.name, plan.flat);
        } else if let Some(target) = copy_target(&e) {
            copies.defer(&e.name, target, mtime);
        } else if is_symlink(&e) {
            // Creating symlinks needs extra rights on Windows.
            stats.skipped += 1;
        } else {
            match save_file(job, &plan.dest, &e.name, mtime, plan.flat, plan.overwrite, reader) {
                Ok(Some((path, n))) => {
                    stats.files += 1;
                    stats.bytes += n;
                    copies.saved(&e.name, path);
                }
                Ok(None) => stats.skipped += 1,
                Err(SzError::Broken(m) | SzError::Unsupported(m)) => stats.warnings.push(m),
                Err(e) => return Err(e),
            }
        }
        Ok(left > 0)
    });
    let seen = stats.files + stats.skipped + stats.warnings.len() > 0;
    absorb(r, seen, &mut stats.warnings)?;
    copies.finish(plan, job, &mut stats, &|name| read_entry(walk, info, name))?;
    settle(stats)
}

pub(super) fn test(walk: &Walk, info: &ArchiveInfo, job: &Job) -> Result<Stats> {
    let mut stats = Stats::default();
    let mut buf = vec![0u8; 128 * 1024];
    let r = walk(&info.path, &info.ctx, &mut |e, reader| {
        job.check()?;
        job.file_started(&e.name, e.size);
        if !e.is_dir {
            loop {
                job.check()?;
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        stats.bytes += n as u64;
                        job.add_bytes(n as u64);
                    }
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => {}
                    Err(err) => {
                        stats.warnings.push(format!("{}: {err}", e.name));
                        return Ok(true);
                    }
                }
            }
        }
        if !e.is_dir && !is_symlink(&e) {
            stats.files += 1;
        }
        job.file_done();
        Ok(true)
    });
    let seen = stats.files + stats.warnings.len() > 0;
    absorb(r, seen, &mut stats.warnings)?;
    settle(stats)
}

pub(super) fn read_entry(walk: &Walk, info: &ArchiveInfo, name: &str) -> Result<Vec<u8>> {
    let name = info.find(name).and_then(copy_target).unwrap_or(name);
    let mut out: Option<Vec<u8>> = None;
    walk(&info.path, &info.ctx, &mut |e, reader| {
        if e.name != name || e.is_dir {
            return Ok(true);
        }
        let mut data = Vec::with_capacity(e.size.min(64 * 1024 * 1024) as usize);
        reader
            .read_to_end(&mut data)
            .map_err(|err| SzError::Broken(format!("{name}: {err}")))?;
        out = Some(data);
        Ok(false)
    })?;
    out.ok_or_else(|| SzError::Format("Entry not found".into()))
}

// ---------------------------------------------------------------------------
// Links
// ---------------------------------------------------------------------------

/// Another entry this one shares its data with (hard links, RAR references).
/// Shown as "= target" among the entry's extra facts.
pub(super) fn copy_target(e: &Entry) -> Option<&str> {
    e.extra.iter().find_map(|x| x.strip_prefix("= "))
}

pub(super) fn is_symlink(e: &Entry) -> bool {
    e.extra.iter().any(|x| x.starts_with("-> "))
}

/// Entries that are copies of others, made once the originals are on disk.
#[derive(Default)]
pub(super) struct Copies {
    /// Where each entry was written; only kept when the archive has copies.
    saved: Option<HashMap<String, PathBuf>>,
    pending: Vec<(String, String, Option<i64>)>,
}

impl Copies {
    pub(super) fn new(info: &ArchiveInfo) -> Self {
        let any = info.entries.iter().any(|e| copy_target(e).is_some());
        Self {
            saved: any.then(HashMap::new),
            pending: Vec::new(),
        }
    }

    pub(super) fn saved(&mut self, name: &str, path: PathBuf) {
        if let Some(map) = self.saved.as_mut() {
            map.insert(name.to_string(), path);
        }
    }

    pub(super) fn defer(&mut self, name: &str, target: &str, mtime: Option<i64>) {
        self.pending.push((name.to_string(), target.to_string(), mtime));
    }

    /// `read` fetches an original that isn't part of this extraction.
    pub(super) fn finish(
        self,
        plan: &ExtractPlan,
        job: &Job,
        stats: &mut Stats,
        read: &dyn Fn(&str) -> Result<Vec<u8>>,
    ) -> Result<()> {
        let saved = self.saved.unwrap_or_default();
        for (name, target, mtime) in self.pending {
            job.check()?;
            job.file_started(&name, 0);
            let save = |r: &mut dyn Read| {
                save_file(job, &plan.dest, &name, mtime, plan.flat, plan.overwrite, r)
            };
            let out = match saved.get(&target) {
                Some(path) => save(&mut std::fs::File::open(path)?),
                None => read(&target).and_then(|data| save(&mut data.as_slice())),
            };
            match out {
                Ok(Some((_, n))) => {
                    stats.files += 1;
                    stats.bytes += n;
                }
                Ok(None) => stats.skipped += 1,
                Err(SzError::Broken(m) | SzError::Unsupported(m) | SzError::Format(m)) => {
                    stats.warnings.push(format!("{name}: {m}"));
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Readers and parsing helpers
// ---------------------------------------------------------------------------

/// A member's data: fails unless exactly `left` bytes arrive and, when
/// known, their CRC-32 matches.
pub(super) struct Exact<R> {
    inner: R,
    left: u64,
    crc: Option<(crc32fast::Hasher, u32)>,
}

impl<R: Read> Exact<R> {
    pub(super) fn new(inner: R, size: u64, crc: Option<u32>) -> Self {
        Self {
            inner,
            left: size,
            crc: crc.map(|c| (crc32fast::Hasher::new(), c)),
        }
    }

    /// Bytes not read yet.
    pub(super) fn left(&self) -> u64 {
        self.left
    }
}

impl<R: Read> Read for Exact<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.left == 0 {
            if let Some((h, want)) = self.crc.take() {
                if h.finalize() != want {
                    return Err(damaged("CRC mismatch"));
                }
            }
            return Ok(0);
        }
        let room = buf.len().min(self.left.min(usize::MAX as u64) as usize);
        let n = self.inner.read(&mut buf[..room])?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the data ends too early"));
        }
        self.left -= n as u64;
        if let Some((h, _)) = self.crc.as_mut() {
            h.update(&buf[..n]);
        }
        Ok(n)
    }
}

pub(super) fn damaged(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

/// Read and drop `n` bytes.
pub(super) fn skip(r: &mut dyn Read, n: u64) -> io::Result<()> {
    let got = io::copy(&mut r.take(n), &mut io::sink())?;
    if got < n {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the archive is truncated"));
    }
    Ok(())
}

pub(super) fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
pub(super) fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
pub(super) fn le64(b: &[u8], o: usize) -> u64 {
    u64::from(le32(b, o)) | u64::from(le32(b, o + 4)) << 32
}
pub(super) fn be32(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

pub(super) fn local_time(secs: i64) -> Option<chrono::DateTime<chrono::Local>> {
    chrono::DateTime::from_timestamp(secs, 0).map(|d| d.with_timezone(&chrono::Local))
}

/// MS-DOS date and time, which are local time.
pub(super) fn dos_time(date: u16, time: u16) -> Option<chrono::DateTime<chrono::Local>> {
    let d = chrono::NaiveDate::from_ymd_opt(
        1980 + i32::from(date >> 9),
        u32::from(date >> 5 & 15),
        u32::from(date & 31),
    )?;
    let t = d.and_hms_opt(
        u32::from(time >> 11),
        u32::from(time >> 5 & 63),
        u32::from(time & 31) * 2,
    )?;
    chrono::TimeZone::from_local_datetime(&chrono::Local, &t).earliest()
}

/// Entry paths as SuperZip keeps them: '/' separated, no "./" or leading '/'.
/// ".." is kept, so extraction still refuses it.
pub(super) fn clean_name(name: &str) -> String {
    name.split(['/', '\\'])
        .filter(|p| !p.is_empty() && *p != ".")
        .collect::<Vec<_>>()
        .join("/")
}
