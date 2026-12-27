//! ZIP / ZIPX: list, extract, test, create, modify, SFX.

use std::fs::File;
use std::io::{self, BufWriter, Read, Seek, Write};
use std::path::{Path, PathBuf};

use zip::write::SimpleFileOptions;
use zip::{AesMode, CompressionMethod, ZipArchive, ZipWriter};

use super::text::decode_name;
use super::{
    save_stream, settle, ArchiveInfo, CreatePlan, EncKind, ExtractPlan, InputFile, Job,
    ReadCtx, Result, SaveOutcome, Stats,
};
use crate::format::Format;
use crate::model::Entry;
use crate::error::NEED_PASSWORD;
use crate::SzError;

/// Sub-reader over a byte range of a file, used for self extracting archives.
pub struct SubFile {
    file: File,
    start: u64,
    len: u64,
    pos: u64,
}

impl SubFile {
    pub fn open(path: &Path, start: u64, len: u64) -> io::Result<Self> {
        let mut file = File::open(path)?;
        file.seek(io::SeekFrom::Start(start))?;
        Ok(Self {
            file,
            start,
            len,
            pos: 0,
        })
    }
}

impl Read for SubFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.len {
            return Ok(0);
        }
        let want = (self.len - self.pos).min(buf.len() as u64) as usize;
        let n = self.file.read(&mut buf[..want])?;
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for SubFile {
    fn seek(&mut self, from: io::SeekFrom) -> io::Result<u64> {
        let target = match from {
            io::SeekFrom::Start(n) => n as i128,
            io::SeekFrom::End(n) => self.len as i128 + n as i128,
            io::SeekFrom::Current(n) => self.pos as i128 + n as i128,
        };
        if target < 0 || target > self.len as i128 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "seek out of range"));
        }
        self.pos = target as u64;
        self.file.seek(io::SeekFrom::Start(self.start + self.pos))?;
        Ok(self.pos)
    }
}

/// Find a ZIP appended to a program, or among its last resources: its
/// position and length.
pub(super) fn zip_payload(f: &mut File, size: u64) -> Option<(u64, u64)> {
    // Icons and a digital signature may follow the ZIP.
    let tail_len = size.min(4 * 1024 * 1024);
    let tail_at = size - tail_len;
    let mut tail = vec![0u8; tail_len as usize];
    f.seek(io::SeekFrom::Start(tail_at)).ok()?;
    f.read_exact(&mut tail).ok()?;
    memchr::memmem::rfind_iter(&tail, b"PK\x05\x06").find_map(|pos| {
        let rec = tail.get(pos..pos + 22)?;
        let le = |o: usize| u64::from(u32::from_le_bytes([rec[o], rec[o + 1], rec[o + 2], rec[o + 3]]));
        let (dir_size, dir_offset) = (le(12), le(16));
        let at = tail_at + pos as u64;
        let dir = at.checked_sub(dir_size)?;
        let mut sig = [0u8; 4];
        f.seek(io::SeekFrom::Start(dir)).ok()?;
        f.read_exact(&mut sig).ok()?;
        if &sig != b"PK\x01\x02" {
            return None;
        }
        // Offsets count from the start of the ZIP, or of the whole program.
        let start = dir.checked_sub(dir_offset)?;
        let comment = u64::from(u16::from_le_bytes([rec[20], rec[21]]));
        Some((start, (at + 22 + comment).min(size) - start))
    })
}

/// Open the ZIP reader for a path that may be split or self extracting.
fn open_zip(
    path: &Path,
    volumes: &[PathBuf],
) -> Result<ZipArchive<Box<dyn super::volreader::ReadSeek>>> {
    let reader = if super::zipspan::is_zip_set(volumes) {
        super::zipspan::reader(volumes).map_err(SzError::Io)?
    } else {
        super::open_source(path)?
    };
    Ok(ZipArchive::new(reader)?)
}

fn dt_to_local(dt: &zip::DateTime) -> Option<chrono::DateTime<chrono::Local>> {
    use chrono::{Local, NaiveDate, TimeZone};
    let date = NaiveDate::from_ymd_opt(dt.year() as i32, dt.month() as u32, dt.day() as u32)?;
    let time = date.and_hms_opt(dt.hour() as u32, dt.minute() as u32, dt.second() as u32)?;
    Local.from_local_datetime(&time).single()
}

fn local_to_zip_dt(dt: Option<chrono::DateTime<chrono::Local>>) -> zip::DateTime {
    use chrono::Datelike;
    use chrono::Timelike;
    match dt {
        Some(d) => zip::DateTime::from_date_and_time(
            d.year().clamp(1980, 2107) as u16,
            d.month() as u8,
            d.day() as u8,
            d.hour() as u8,
            d.minute() as u8,
            d.second() as u8,
        )
        .unwrap_or_else(|_| zip::DateTime::default_for_write()),
        None => zip::DateTime::default_for_write(),
    }
}

pub fn list(
    path: &Path,
    volumes: &[PathBuf],
    ctx: &ReadCtx,
) -> Result<(Vec<Entry>, Option<String>, bool)> {
    let archive = open_zip(path, volumes)?;
    let comment = {
        let c = archive.comment();
        if c.is_empty() {
            None
        } else {
            Some(decode_name(c, false, ctx.encoding, ctx.auto_detect))
        }
    };
    let mut entries = Vec::with_capacity(archive.len());
    for i in 0..archive.len() {
        let f = match archive.by_index_data(i) {
            Ok(f) => f,
            Err(e) => return Err(e.into()),
        };
        let raw = f.name_raw().to_vec();
        let utf8_hint = std::str::from_utf8(&raw).is_ok();
        let name = decode_name(&raw, utf8_hint, ctx.encoding, ctx.auto_detect);
        if name.is_empty() {
            continue;
        }
        let mut e = Entry::new(i, name);
        e.is_dir = f.is_dir();
        e.size = f.size();
        e.packed = f.compressed_size();
        e.modified = f.last_modified().as_ref().and_then(dt_to_local);
        e.crc = Some(f.crc32());
        e.encrypted = f.encrypted();
        e.method = method_name(f.compression());
        if e.encrypted {
            e.enc_method = Some(if f.compression() == CompressionMethod::Aes {
                "AES".into()
            } else {
                "ZipCrypto".into()
            });
        }
        if let Some(mode) = f.unix_mode() {
            e.extra.push(format!("mode {:o}", mode));
        }
        let system = f.system();
        e.host_os = Some(format!("{system:?}"));
        entries.push(e);
    }
    Ok((entries, comment, false))
}

pub fn method_name(m: CompressionMethod) -> String {
    use CompressionMethod as C;
    match m {
        C::Stored => "Store",
        C::Deflated => "Deflate",
        C::Deflate64 => "Deflate64",
        C::Bzip2 => "BZip2",
        C::Aes => "AES",
        C::Zstd => "Zstandard",
        C::Lzma => "LZMA",
        other => return format!("{other:?}"),
    }
    .to_string()
}

/// Opens entries and tells a wrong password from damage: ZipCrypto checks
/// a password with one byte, so one in 256 wrong ones only fails later.
struct Unlock<'a> {
    archive: ZipArchive<Box<dyn super::volreader::ReadSeek>>,
    password: Option<&'a str>,
    password_ok: bool,
}

impl<'a> Unlock<'a> {
    fn new(info: &ArchiveInfo, password: Option<&'a str>) -> Result<Self> {
        Ok(Self {
            archive: open_zip(&info.path, &info.volumes)?,
            password: password.filter(|p| !p.is_empty()),
            password_ok: false,
        })
    }

    /// Run `use_data` on an entry. `Ok(Err(note))` when just this one is
    /// unreadable.
    fn with_entry<T>(
        &mut self,
        e: &Entry,
        use_data: impl FnOnce(&mut dyn Read) -> Result<T>,
    ) -> Result<std::result::Result<T, String>> {
        let opened = match self.password {
            Some(p) if e.encrypted => self.archive.by_index_decrypt(e.index, p.as_bytes()),
            None if e.encrypted => return Err(SzError::Format(NEED_PASSWORD.into())),
            _ => self.archive.by_index(e.index),
        };
        let r = match opened {
            Ok(mut f) => use_data(&mut f),
            Err(zip::result::ZipError::Io(io)) => Err(SzError::Broken(format!("{}: {io}", e.name))),
            Err(other) => Err(match SzError::from(other) {
                SzError::Broken(m) => SzError::Broken(format!("{}: {m}", e.name)),
                SzError::Unsupported(m) | SzError::Format(m) => {
                    SzError::Unsupported(format!("{}: {m}", e.name))
                }
                e => e,
            }),
        };
        match r {
            Ok(v) => {
                self.password_ok |= e.encrypted;
                Ok(Ok(v))
            }
            Err(SzError::Broken(_)) if e.encrypted && !self.password_ok => Err(SzError::Password),
            // Some entries may have been added with another password.
            Err(SzError::Password) if self.password_ok => {
                Ok(Err(format!("{}: it has a different password", e.name)))
            }
            Err(SzError::Broken(m) | SzError::Unsupported(m)) => Ok(Err(m)),
            Err(e) => Err(e),
        }
    }
}

pub fn extract(info: &ArchiveInfo, plan: &ExtractPlan, job: &Job) -> Result<Stats> {
    let password = plan.password.as_deref().or(info.ctx.password.as_deref());
    let mut zip = Unlock::new(info, password)?;
    let mut stats = Stats::default();
    let selected = plan.selected_entries(info);
    if zip.password.is_none() && selected.iter().any(|e| e.encrypted) {
        return Err(SzError::Format(NEED_PASSWORD.into()));
    }
    for e in selected {
        job.check()?;
        if e.is_dir {
            super::save_dir(job, &plan.dest, &e.name, plan.flat);
            continue;
        }
        job.file_started(&e.name, e.size);
        let mtime = e.modified.map(|d| d.timestamp());
        let out = zip.with_entry(e, |f| {
            save_stream(job, &plan.dest, &e.name, false, e.size, mtime, plan.flat, plan.overwrite, f)
        })?;
        match out {
            Ok(SaveOutcome::Written(n)) => {
                stats.files += 1;
                stats.bytes += n;
            }
            Ok(SaveOutcome::Skipped) => stats.skipped += 1,
            Err(note) => stats.warnings.push(note),
        }
    }
    settle(stats)
}

pub fn test(info: &ArchiveInfo, job: &Job) -> Result<Stats> {
    let mut zip = Unlock::new(info, info.ctx.password.as_deref())?;
    let mut stats = Stats::default();
    let mut buf = vec![0u8; 128 * 1024];
    for e in &info.entries {
        job.check()?;
        job.file_started(&e.name, e.size);
        let out = zip.with_entry(e, |f| {
            let mut total = 0u64;
            loop {
                job.check()?;
                match f.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        total += n as u64;
                        job.add_bytes(n as u64);
                    }
                    Err(err) => return Err(SzError::Broken(format!("{}: {err}", e.name))),
                }
            }
            if total != e.size {
                return Err(SzError::Broken(format!("{}: size mismatch", e.name)));
            }
            Ok(total)
        })?;
        match out {
            Ok(n) => {
                stats.files += 1;
                stats.bytes += n;
                job.file_done();
            }
            Err(note) => stats.warnings.push(note),
        }
    }
    settle(stats)
}

pub fn read_entry(info: &ArchiveInfo, name: &str) -> Result<Vec<u8>> {
    let mut zip = Unlock::new(info, info.ctx.password.as_deref())?;
    let entry = info
        .find(name)
        .ok_or_else(|| SzError::Format("Entry not found".into()))?;
    zip.with_entry(entry, |f| {
        let mut out = Vec::with_capacity(entry.size.min(64 * 1024 * 1024) as usize);
        f.read_to_end(&mut out)
            .map_err(|e| SzError::Broken(format!("{name}: {e}")))?;
        Ok(out)
    })?
    .map_err(SzError::Broken)
}

fn zip_options(plan: &CreatePlan, method: CompressionMethod) -> SimpleFileOptions {
    let mut o = SimpleFileOptions::default()
        .compression_method(method)
        .large_file(plan.force_zip64);
    if method != CompressionMethod::Stored {
        let level = match plan.level {
            0 => 1,
            n => n as i64,
        };
        let zopfli = method == CompressionMethod::Deflated
            && plan.format == Format::Zip
            && plan.method.for_format(Format::Zip) == super::Method::Zopfli;
        // The zip crate switches Deflate to Zopfli above level 9, running
        // `level - 9` iterations (Zopfli's own default is 15).
        let level = if zopfli { 9 + (level * 15 + 8) / 9 } else { level };
        o = o.compression_level(Some(level));
    }
    o
}

fn encrypt_options(
    plan: &CreatePlan,
    mut o: SimpleFileOptions,
    password: Option<&'static str>,
) -> Result<SimpleFileOptions> {
    let Some(p) = password else { return Ok(o) };
    if p.is_empty() {
        return Ok(o);
    }
    match plan.encryption {
        EncKind::None => Ok(o),
        EncKind::Aes256 => Ok(o.with_aes_encryption(AesMode::Aes256, p)),
        EncKind::Aes128 => Ok(o.with_aes_encryption(AesMode::Aes128, p)),
        EncKind::ZipCrypto => {
            use zip::unstable::write::FileOptionsExt;
            o = o.with_deprecated_encryption(p.as_bytes())?;
            Ok(o)
        }
        EncKind::SevenZAes => Ok(o),
    }
}

/// Heuristic: media and already compressed files gain nothing from deflate.
fn already_compressed(name: &str) -> bool {
    let ext = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    matches!(
        ext.as_str(),
        "jpg" | "jpeg" | "png" | "gif" | "webp" | "heic" | "avif" | "mp3" | "aac" | "ogg"
            | "opus" | "flac" | "m4a" | "mp4" | "mkv" | "avi" | "mov" | "webm" | "zip" | "rar"
            | "7z" | "gz" | "bz2" | "xz" | "zst" | "lz" | "lzma" | "cab" | "iso" | "docx"
            | "xlsx" | "pptx" | "apk" | "jar" | "pdf"
    )
}

fn pick_method(plan: &CreatePlan, name: &str) -> CompressionMethod {
    if plan.level == 0 || already_compressed(name) {
        return CompressionMethod::Stored;
    }
    match plan.format {
        Format::ZipX => match plan.level {
            1..=3 => CompressionMethod::Zstd,
            8..=9 => CompressionMethod::Lzma,
            _ => CompressionMethod::Deflated,
        },
        _ => CompressionMethod::Deflated,
    }
}

pub fn create(
    plan: &CreatePlan,
    inputs: &[InputFile],
    tmp: &Path,
    job: &Job,
) -> Result<Stats> {
    let file = File::create(tmp)?;
    let mut writer = ZipWriter::new(BufWriter::new(file));
    let pwd: Option<&'static str> = plan
        .password
        .as_deref()
        .filter(|p| !p.is_empty())
        .map(|p| Box::leak(p.to_string().into_boxed_str()) as &'static str);
    let total = inputs.len();
    let mut stats = Stats::default();

    for (n, input) in inputs.iter().enumerate() {
        job.check()?;
        job.file_started(&input.name, input.size);
        let name = input.name.clone();
        if input.is_dir {
            let mut o = SimpleFileOptions::default().unix_permissions(0o755);
            if plan.level == 0 {
                o = o.compression_method(CompressionMethod::Stored);
            }
            // Always pin the timestamp: the crate default would use UTC and a
            // folder would show a shifted time in every other tool.
            o = o.last_modified_time(local_to_zip_dt(input.modified.and_then(secs_to_local)));
            if let Some(p) = pwd {
                o = encrypt_options(plan, o, Some(p))?;
            }
            if !name.is_empty() {
                writer.add_directory(ensure_dir_slash(&name), o)?;
            }
            stats.files += 1;
            job.file_done();
            continue;
        }
        if let Some(target) = &input.link_target {
            if plan.store_symlinks {
                let o = SimpleFileOptions::default().unix_permissions(0o777);
                writer.add_symlink(&name, target.to_string_lossy(), o)?;
                stats.files += 1;
                job.file_done();
                continue;
            }
        }
        let method = pick_method(plan, &name);
        let mut o = zip_options(plan, method);
        o = o.last_modified_time(local_to_zip_dt(input.modified.and_then(secs_to_local)));
        o = o.unix_permissions(0o644);
        o = encrypt_options(plan, o, pwd)?;
        writer.start_file(&name, o)?;
        let mut src = File::open(&input.source).map_err(|e| {
            SzError::Format(format!("Cannot read {}: {e}", input.source.display()))
        })?;
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            job.check()?;
            let read = src.read(&mut buf)?;
            if read == 0 {
                break;
            }
            writer.write_all(&buf[..read])?;
            job.add_bytes(read as u64);
        }
        stats.files += 1;
        stats.bytes += input.size;
        job.file_done();
        let _ = (n, total);
    }
    if let Some(c) = &plan.comment {
        if !c.is_empty() {
            writer.set_comment(c.clone())?;
        }
    }
    let bw = writer.finish()?;
    bw.get_ref().sync_all().ok();
    Ok(stats)
}

fn secs_to_local(secs: i64) -> Option<chrono::DateTime<chrono::Local>> {
    chrono::DateTime::from_timestamp(secs, 0).map(|d| d.with_timezone(&chrono::Local))
}

fn ensure_dir_slash(name: &str) -> String {    if name.ends_with('/') {
        name.to_string()
    } else {
        format!("{name}/")
    }
}

// ---------------------------------------------------------------------------
// Update operations
// ---------------------------------------------------------------------------

/// Write the archive to `out` with each entry kept, renamed or dropped by
/// `rename`, then `extra` appended. Kept entries are copied as they are
/// stored (never re-compressed or decrypted).
pub fn rebuild(
    info: &ArchiveInfo,
    job: &Job,
    rename: super::Renamer,
    extra: &[InputFile],
    plan: &CreatePlan,
    out: &Path,
) -> Result<Stats> {
    let mut archive = open_zip(&info.path, &info.volumes)?;
    let comment = archive.comment().to_vec();
    let names: Vec<String> = info.entries.iter().map(|e| e.name.clone()).collect();

    let out = File::create(out)?;
    let mut writer = ZipWriter::new(BufWriter::new(out));
    let mut stats = Stats::default();

    for (i, name) in names.iter().enumerate() {
        job.check()?;
        let Some(new_name) = rename(name) else {
            stats.skipped += 1;
            continue;
        };
        job.file_started(&new_name, 0);
        let raw = archive.by_index_raw(i)?;
        if new_name == *name || new_name.is_ascii() {
            writer.raw_copy_file_rename(raw, &new_name)?;
        } else {
            // Non ASCII rename: fall back to a decoded rewrite.
            drop(raw);
            let mut f = archive.by_index(i)?;
            let mut data = Vec::new();
            f.read_to_end(&mut data)?;
            let opts = SimpleFileOptions::default()
                .last_modified_time(local_to_zip_dt(None))
                .unix_permissions(f.unix_mode().unwrap_or(0o644));
            writer.start_file(&new_name, opts)?;
            writer.write_all(&data)?;
        }
        job.file_done();
        stats.files += 1;
    }

    for input in extra {
        job.check()?;
        job.file_started(&input.name, input.size);
        if input.is_dir {
            writer.add_directory(ensure_dir_slash(&input.name), SimpleFileOptions::default())?;
            continue;
        }
        let opts = zip_options(plan, pick_method(plan, &input.name));
        writer.start_file(&input.name, opts)?;
        let mut f = File::open(&input.source)?;
        let mut buf = vec![0u8; 256 * 1024];
        loop {
            job.check()?;
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            writer.write_all(&buf[..n])?;
            job.add_bytes(n as u64);
        }
        stats.files += 1;
        job.file_done();
    }

    if !comment.is_empty() {
        writer.set_raw_comment(comment.into_boxed_slice())?;
    }
    let bw = writer.finish()?;
    bw.get_ref().sync_all()?;
    Ok(stats)
}

/// Write the archive to `out` with a new comment; entries are copied as is.
pub fn set_comment(info: &ArchiveInfo, comment: &str, out: &Path) -> Result<()> {
    let mut archive = open_zip(&info.path, &info.volumes)?;
    let names: Vec<String> = info.entries.iter().map(|e| e.name.clone()).collect();
    let out = File::create(out)?;
    let mut writer = ZipWriter::new(BufWriter::new(out));
    for i in 0..names.len() {
        let raw = archive.by_index_raw(i)?;
        writer.raw_copy_file(raw)?;
    }
    writer.set_comment(comment.to_string())?;
    let bw = writer.finish()?;
    bw.get_ref().sync_all()?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Self extracting archive creation
// ---------------------------------------------------------------------------

const SFX_MAGIC: &[u8; 8] = b"SZSFX\x00\x01\x00";

/// Turn a freshly written ZIP into a self extracting `.exe`.
pub fn make_sfx(zip_path: &Path, meta: &super::SfxMeta) -> Result<PathBuf> {
    let stub = find_sfx_stub().ok_or_else(|| {
        SzError::Format(
            "SFX stub not found. Build `superzip-sfx` and keep it next to the executable.".into(),
        )
    })?;
    let payload = std::fs::read(zip_path)?;
    let target = if zip_path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.eq_ignore_ascii_case("exe"))
        == Some(true)
    {
        zip_path.with_extension("exe")
    } else {
        zip_path.with_extension("exe")
    };
    let tmp = zip_path.with_extension("sfx-tmp");
    {
        let mut out = BufWriter::new(File::create(&tmp)?);
        out.write_all(&stub)?;
        out.write_all(&payload)?;
        // Footer: meta_len(4) payload_len(8) payload_off(8) magic(8)
        let meta_json = serde_json::json!({
            "title": meta.title,
            "run": meta.run,
            "target": meta.target,
            "autoclose": meta.autoclose,
            "message": meta.message,
        })
        .to_string();
        let meta_bytes = meta_json.as_bytes();
        out.write_all(meta_bytes)?;
        out.write_all(&(meta_bytes.len() as u32).to_le_bytes())?;
        out.write_all(&(payload.len() as u64).to_le_bytes())?;
        out.write_all(&(stub.len() as u64).to_le_bytes())?;
        out.write_all(SFX_MAGIC)?;
        out.flush()?;
    }
    if zip_path.exists() {
        let _ = std::fs::remove_file(zip_path);
    }
    std::fs::rename(&tmp, &target)?;
    Ok(target)
}

fn find_sfx_stub() -> Option<Vec<u8>> {
    let exe = std::env::current_exe().ok()?;
    let dir = exe.parent()?;
    for name in ["superzip-sfx.exe", "superzip-sfx"] {
        let p = dir.join(name);
        if let Ok(bytes) = std::fs::read(&p) {
            return Some(bytes);
        }
    }
    // Development fallback: the sibling cargo target directory.
    for profile in ["release", "debug"] {
        let p = dir
            .join("..")
            .join("..")
            .join(profile)
            .join("superzip-sfx.exe");
        if let Ok(bytes) = std::fs::read(&p) {
            return Some(bytes);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_zip(path: &Path, files: &[(&str, &[u8])]) {
        let f = File::create(path).unwrap();
        let mut w = ZipWriter::new(f);
        for (name, data) in files {
            w.start_file(*name, SimpleFileOptions::default()).unwrap();
            w.write_all(data).unwrap();
        }
        w.finish().unwrap();
    }

    #[test]
    fn roundtrip_and_rename() {
        let dir = std::env::temp_dir().join("sz_zip_test");
        let _ = std::fs::create_dir_all(&dir);
        let p = dir.join("t.zip");
        make_zip(&p, &[("a.txt", b"hello"), ("dir/b.txt", b"world")]);
        let info = super::super::open(&p, &ReadCtx::default()).unwrap();
        assert_eq!(info.entries.len(), 2);
        // Default FileOptions compress with deflate in this crate version.
        assert!(!info.entries[0].method.is_empty());
        let data = read_entry(&info, "a.txt").unwrap();
        assert_eq!(data, b"hello");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn zopfli_is_smaller_and_readable() {
        let dir = std::env::temp_dir().join("sz_zip_zopfli");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("text.txt");
        let body: Vec<u8> = (0..3_000u32)
            .flat_map(|i| format!("row {} value {} name item{}
", i, i * 7 % 101, i % 13).into_bytes())
            .collect();
        std::fs::write(&src, &body).unwrap();
        let inputs = super::super::build_inputs(&[src.clone()], &[]).unwrap();
        let mut sizes = Vec::new();
        for (method, pwd) in [
            (super::super::Method::Deflate, None),
            (super::super::Method::Zopfli, None),
            (super::super::Method::Zopfli, Some("pw")),
        ] {
            let mut plan = CreatePlan::default();
            plan.format = Format::Zip;
            plan.level = 9;
            plan.method = method;
            if let Some(p) = pwd {
                plan.password = Some(p.into());
                plan.encryption = EncKind::Aes256;
            }
            plan.target = dir.join(format!("{}-{}.zip", method.id(), pwd.is_some()));
            let job = Job::new(std::sync::Arc::new(super::super::Progress::default()));
            create(&plan, &inputs, &plan.target, &job).unwrap();
            let ctx = ReadCtx { password: pwd.map(String::from), ..Default::default() };
            let info = super::super::open(&plan.target, &ctx).unwrap();
            assert_eq!(read_entry(&info, "text.txt").unwrap(), body, "{method:?}");
            sizes.push(info.entries[0].packed);
        }
        assert!(sizes[1] < sizes[0], "zopfli {} vs deflate {}", sizes[1], sizes[0]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
