//! TAR and the tar family (tgz, tbz, txz, tzst and read-only ones).

use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::path::Path;

use super::members::{clean_name, local_time, Exact, Visit};
use super::text::decode_name;
use super::{ArchiveInfo, CreatePlan, InputFile, Job, ReadCtx, Result, Stats};
use crate::format::Format;
use crate::model::Entry;
use crate::SzError;

fn broken(e: io::Error) -> SzError {
    SzError::Broken(format!("Cannot read the TAR directory: {e}"))
}

fn reader_for(path: &Path, format: Format) -> Result<Box<dyn Read>> {
    let codec = format.codec().unwrap_or(super::codec::Codec::Plain);
    Ok(codec.decoder(super::open_source(path)?)?)
}

/// Decode a member or link name, tolerating legacy non UTF-8 bytes.
fn text(raw: &[u8], ctx: &ReadCtx) -> String {
    decode_name(raw, false, ctx.encoding, ctx.auto_detect)
}

/// The path as listed: a leading "./" is dropped, so "." itself is empty.
fn entry_name<R: Read>(e: &tar::Entry<R>, ctx: &ReadCtx) -> String {
    clean_name(&text(&e.path_bytes(), ctx))
}

fn link_name<R: Read>(e: &tar::Entry<R>, ctx: &ReadCtx) -> String {
    e.link_name_bytes().map(|n| text(&n, ctx)).unwrap_or_default()
}

/// Visit the members of a TAR stream, listed under `prefix`. `true` when the
/// visitor stopped early.
pub(super) fn walk_stream<R: Read>(
    reader: R,
    prefix: &str,
    method: &str,
    ctx: &ReadCtx,
    visit: &mut Visit,
) -> Result<bool> {
    let mut archive = tar::Archive::new(reader);
    for e in archive.entries().map_err(broken)? {
        let mut e = e.map_err(broken)?;
        let kind = e.header().entry_type();
        // Before POSIX there was no type for folders, just the slash.
        let old_dir = kind.is_file() && e.path_bytes().ends_with(b"/");
        let name = entry_name(&e, ctx);
        if name.is_empty() || kind.is_pax_global_extensions() {
            continue;
        }
        let mut entry = Entry::new(0, format!("{prefix}{name}"));
        entry.is_dir = kind.is_dir() || old_dir;
        entry.method = method.into();
        entry.modified = e.header().mtime().ok().and_then(|t| local_time(t as i64));
        entry.attributes = Some(e.header().mode().unwrap_or(0o644));
        entry.host_os = Some("Unix".into());
        let mut size = 0;
        if kind.is_symlink() {
            entry.extra.push(format!("-> {}", link_name(&e, ctx)));
        } else if kind.is_hard_link() {
            entry.extra.push(format!("= {prefix}{}", clean_name(&link_name(&e, ctx))));
        } else if !entry.is_dir {
            size = e.size();
            entry.size = size;
            entry.packed = size;
        }
        // The tar crate takes the end of a cut-off file for the end of the
        // entry; `Exact` notices.
        if !visit(entry, &mut Exact::new(&mut e, size, None))? {
            return Ok(true);
        }
    }
    // Read to the end, so the compressor can verify its checksum.
    io::copy(&mut archive.into_inner(), &mut io::sink()).map_err(broken)?;
    Ok(false)
}

pub(super) fn walk(path: &Path, format: Format, ctx: &ReadCtx, visit: &mut Visit) -> Result<()> {
    let method = format.codec().map_or("", |c| c.label());
    walk_stream(reader_for(path, format)?, "", method, ctx, visit).map(|_| ())
}

fn gz_level(level: u8) -> u32 {
    match level {
        0 | 1 => 1,
        2 => 3,
        3 => 5,
        4 | 5 => 6,
        6 => 7,
        7 => 8,
        _ => 9,
    }
}

pub fn create(plan: &CreatePlan, inputs: &[InputFile], tmp: &Path, job: &Job) -> Result<Stats> {
    let mut enc = Encoder::new(tmp, plan.format, plan.level)?;
    let stats = write_tar(&mut enc, plan, inputs, job)?;
    enc.finish()
        .map_err(|e| SzError::Format(format!("Cannot finish the TAR: {e}")))?;
    Ok(stats)
}

fn write_tar<W: Write>(writer: W, plan: &CreatePlan, inputs: &[InputFile], job: &Job) -> Result<Stats> {
    let mut builder = tar::Builder::new(writer);
    builder.mode(tar::HeaderMode::Complete);
    let mut stats = Stats::default();
    for input in inputs {
        job.check()?;
        append_input(&mut builder, input, job)?;
        if !input.is_dir && input.link_target.is_none() {
            stats.bytes += input.size;
        }
        stats.files += 1;
        job.file_done();
    }
    let w = builder
        .into_inner()
        .map_err(|e| SzError::Format(format!("Cannot finish the TAR: {e}")))?;
    drop(w);
    let _ = plan;
    Ok(stats)
}

/// Add one file, folder or symlink from disk.
fn append_input<W: Write>(builder: &mut tar::Builder<W>, input: &InputFile, job: &Job) -> Result<()> {
    job.file_started(&input.name, input.size);
    let mut header = tar::Header::new_gnu();
    if input.is_dir {
        header.set_entry_type(tar::EntryType::Directory);
        header.set_size(0);
        header.set_mode(0o755);
    } else if input.link_target.is_some() {
        header.set_entry_type(tar::EntryType::Symlink);
        header.set_size(0);
        header.set_mode(0o777);
    } else {
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(input.size);
        header.set_mode(0o644);
    }
    header.set_mtime(input.modified.unwrap_or(0).max(0) as u64);
    if let Some(target) = &input.link_target {
        builder
            .append_link(&mut header, &input.name, target)
            .map_err(|e| SzError::Format(format!("Cannot add {}: {e}", input.name)))?;
    } else if input.is_dir {
        let mut name = input.name.clone();
        if !name.ends_with('/') {
            name.push('/');
        }
        builder
            .append_data(&mut header, &name, std::io::empty())
            .map_err(|e| SzError::Format(format!("Cannot add {name}: {e}")))?;
    } else {
        let f = File::open(&input.source).map_err(|e| {
            SzError::Format(format!("Cannot read {}: {e}", input.source.display()))
        })?;
        let mut counted = CountingReader {
            inner: f,
            job,
            buf: Vec::new(),
        };
        builder
            .append_data(&mut header, &input.name, &mut counted)
            .map_err(|e| SzError::Format(format!("Cannot add {}: {e}", input.name)))?;
    }
    Ok(())
}

struct CountingReader<'a, R: Read> {
    inner: R,
    job: &'a Job,
    buf: Vec<u8>,
}

impl<R: Read> Read for CountingReader<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(out)?;
        if n > 0 {
            self.job.add_bytes(n as u64);
        }
        let _ = &self.buf;
        Ok(n)
    }
}

// ---------------------------------------------------------------------------
// Editing
// ---------------------------------------------------------------------------

/// The output stream for a tar of `format`, finished explicitly so a write
/// error at the end is reported instead of lost in a destructor.
enum Encoder {
    Plain(BufWriter<File>),
    Gz(flate2::write::GzEncoder<BufWriter<File>>),
    Bz(bzip2::write::BzEncoder<BufWriter<File>>),
    Xz(xz2::write::XzEncoder<BufWriter<File>>),
    Zst(zstd::stream::write::Encoder<'static, BufWriter<File>>),
}

impl Encoder {
    fn new(path: &Path, format: Format, level: u8) -> Result<Self> {
        let file = BufWriter::with_capacity(256 * 1024, File::create(path)?);
        let level = level.clamp(0, 9);
        Ok(match format {
            Format::Tgz => Encoder::Gz(flate2::write::GzEncoder::new(
                file,
                flate2::Compression::new(gz_level(level)),
            )),
            Format::Tbz2 => Encoder::Bz(bzip2::write::BzEncoder::new(
                file,
                bzip2::Compression::new(level.max(1) as u32),
            )),
            Format::Txz => Encoder::Xz(xz2::write::XzEncoder::new(file, level.max(1) as u32)),
            Format::Tzst => Encoder::Zst(
                zstd::stream::write::Encoder::new(file, level as i32)
                    .map_err(|e| SzError::Format(e.to_string()))?,
            ),
            _ => Encoder::Plain(file),
        })
    }

    fn finish(self) -> std::io::Result<()> {
        let mut file = match self {
            Encoder::Plain(f) => f,
            Encoder::Gz(e) => e.finish()?,
            Encoder::Bz(e) => e.finish()?,
            Encoder::Xz(e) => e.finish()?,
            Encoder::Zst(e) => e.finish()?,
        };
        file.flush()?;
        file.get_ref().sync_all()
    }
}

impl Write for Encoder {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Encoder::Plain(w) => w.write(buf),
            Encoder::Gz(w) => w.write(buf),
            Encoder::Bz(w) => w.write(buf),
            Encoder::Xz(w) => w.write(buf),
            Encoder::Zst(w) => w.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Encoder::Plain(w) => w.flush(),
            Encoder::Gz(w) => w.flush(),
            Encoder::Bz(w) => w.flush(),
            Encoder::Xz(w) => w.flush(),
            Encoder::Zst(w) => w.flush(),
        }
    }
}

/// Write the archive to `out` with each entry kept, renamed or dropped by
/// `keep`, then `extra` appended. Headers (type, mode, owner, times, link
/// targets) are copied; data is copied unchanged. A compressed tar is
/// compressed again at `plan.level`.
pub fn rebuild(
    info: &ArchiveInfo,
    job: &Job,
    keep: super::Renamer,
    extra: &[InputFile],
    plan: &CreatePlan,
    out: &Path,
) -> Result<Stats> {
    let reader = reader_for(&info.path, info.format)?;
    let mut archive = tar::Archive::new(reader);
    let mut enc = Encoder::new(out, info.format, plan.level)?;
    let mut stats = Stats::default();
    {
        let mut builder = tar::Builder::new(&mut enc);
        builder.mode(tar::HeaderMode::Complete);
        builder.follow_symlinks(false);
        let iter = archive
            .entries()
            .map_err(|e| SzError::Broken(format!("Cannot read the TAR directory: {e}")))?;
        for (i, e) in iter.enumerate() {
            job.check()?;
            let mut e = e.map_err(|err| SzError::Broken(format!("TAR entry {i}: {err}")))?;
            let name = entry_name(&e, &info.ctx);
            let Some(new_name) = keep(&name) else {
                continue;
            };
            // Entries that keep their name keep its exact spelling ("./a").
            let new_name = if new_name == name {
                text(&e.path_bytes(), &info.ctx)
            } else {
                new_name
            };
            job.file_started(&name, e.size());
            let mut header = e.header().clone();
            // Sizes and long names may live in PAX / GNU records; the
            // builder writes fresh ones as needed.
            header.set_size(e.size());
            let kind = header.entry_type();
            let fail = |err: std::io::Error| SzError::Format(format!("Cannot write {new_name}: {err}"));
            if kind.is_symlink() || kind.is_hard_link() {
                let target = link_name(&e, &info.ctx);
                // A hard link names another entry: follow that entry's rename.
                let target = match clean_name(&target) {
                    old if kind.is_hard_link() => match keep(&old) {
                        Some(new) if new != old => new,
                        _ => target,
                    },
                    _ => target,
                };
                builder.append_link(&mut header, &new_name, &target).map_err(fail)?;
            } else {
                let mut path = new_name.clone();
                if kind.is_dir() && !path.ends_with('/') {
                    path.push('/');
                }
                builder.append_data(&mut header, &path, &mut e).map_err(fail)?;
                stats.bytes += e.size();
            }
            stats.files += 1;
        }
        for input in extra {
            job.check()?;
            append_input(&mut builder, input, job)?;
            if !input.is_dir {
                stats.bytes += input.size;
            }
            stats.files += 1;
            job.file_done();
        }
        builder
            .finish()
            .map_err(|e| SzError::Format(format!("Cannot finish the TAR: {e}")))?;
    }
    enc.finish()
        .map_err(|e| SzError::Format(format!("Cannot finish the TAR: {e}")))?;
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{build_inputs, open as open_archive};

    #[test]
    fn tgz_roundtrip() {
        let dir = std::env::temp_dir().join("sz_tar_test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("hello.txt");
        std::fs::write(&f, b"tar test").unwrap();
        let inputs = build_inputs(&[f.clone()], &[]).unwrap();
        let mut plan = CreatePlan::default();
        plan.format = Format::Tgz;
        plan.target = dir.join("a.tgz");
        let job = Job::new(std::sync::Arc::new(super::super::Progress::default()));
        create(&plan, &inputs, &plan.target, &job).unwrap();
        let info = open_archive(&plan.target, &ReadCtx::default()).unwrap();
        assert_eq!(info.format, Format::Tgz);
        assert!(info.entries.iter().any(|e| e.name == "hello.txt"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
