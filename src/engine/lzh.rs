//! LZH / LHA reading. Writing lives in `lzh_write`.

use std::io::BufReader;
use std::path::Path;

use delharc::header::LhaHeader;
use delharc::LhaDecodeReader;

use super::text::{decode_name, encoding_for};
use super::members::damaged;
use super::{save_stream, settle, ArchiveInfo, ExtractPlan, Job, ReadCtx, Result, SaveOutcome, Stats};
use crate::model::Entry;
use crate::SzError;

fn broken() -> SzError {
    SzError::Broken("Cannot read the LZH structure".into())
}

/// The entry path, '/'-separated, decoded from the raw header bytes.
///
/// delharc escapes every non-ASCII byte as `%xx`, so the name is rebuilt
/// here: the 0x46 code page header picks the charset (65001 = UTF-8, as
/// SuperZip writes it); without one, valid UTF-8 is taken as is and legacy
/// names (usually Shift-JIS) go through the code page / auto-detect logic.
fn entry_name(header: &LhaHeader, ctx: &ReadCtx) -> String {
    let mut file: Option<&[u8]> = None;
    let mut dir: Option<&[u8]> = None;
    let mut codepage: Option<u32> = None;
    for ext in header.iter_extra() {
        match ext {
            [0x01, data @ ..] => file = Some(data),
            [0x02, data @ ..] => dir = Some(data),
            [0x46, a, b, c, d, ..] => codepage = Some(u32::from_le_bytes([*a, *b, *c, *d])),
            _ => {}
        }
    }
    let file = file.unwrap_or(&header.filename);
    let file = file.split(|&b| b == 0).next().unwrap_or_default();
    let mut raw: Vec<u8> = Vec::with_capacity(file.len() + dir.map_or(0, |d| d.len()) + 1);
    if let Some(d) = dir {
        raw.extend_from_slice(d.split(|&b| b == 0).next().unwrap_or_default());
        raw.push(0xFF);
    }
    raw.extend_from_slice(file);
    // 0xFF is the LHa path separator; it never occurs in UTF-8 or Shift-JIS.
    for b in raw.iter_mut() {
        if *b == 0xFF {
            *b = b'/';
        }
    }
    let text = match codepage {
        Some(65001) => String::from_utf8_lossy(&raw).into_owned(),
        Some(cp) => match encoding_for(&cp.to_string()) {
            Some(enc) => enc.decode(&raw).0.into_owned(),
            None => decode_name(&raw, false, ctx.encoding, ctx.auto_detect),
        },
        None => decode_name(&raw, false, ctx.encoding, ctx.auto_detect),
    };
    text.split(['/', '\\'])
        .filter(|p| !p.is_empty() && *p != "." && *p != "..")
        .collect::<Vec<_>>()
        .join("/")
}

type Source = BufReader<Box<dyn super::volreader::ReadSeek>>;

/// The current entry's data, failing at the end if its CRC-16 is wrong.
/// `next_file` discards whatever was not read.
struct Checked<'a>(&'a mut LhaDecodeReader<Source>);

impl std::io::Read for Checked<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        // Folders carry no data and delharc refuses to "decode" `-lhd-`.
        if self.0.header().is_directory() {
            return Ok(0);
        }
        if !self.0.is_decoder_supported() {
            let method = match self.0.header().compression_method() {
                Ok(m) => m.to_string(),
                Err(e) => String::from_utf8_lossy(&e.0).into_owned(),
            };
            return Err(damaged(format!("not supported: LZH method {method}")));
        }
        let n = self.0.read(buf)?;
        if n == 0 && !buf.is_empty() {
            self.0.crc_check().map_err(|_| damaged("CRC mismatch"))?;
        }
        Ok(n)
    }
}

fn read_checked<W: std::io::Write>(
    rd: &mut LhaDecodeReader<Source>,
    out: &mut W,
    name: &str,
) -> Result<u64> {
    std::io::copy(&mut Checked(rd), out).map_err(|e| SzError::Broken(format!("{name}: {e}")))
}

fn mtime_of(header: &LhaHeader) -> Option<chrono::DateTime<chrono::Local>> {
    match header.parse_last_modified() {
        delharc::header::TimestampResult::Naive(ndt) => {
            chrono::TimeZone::from_local_datetime(&chrono::Local, &ndt).single()
        }
        delharc::header::TimestampResult::Utc(dt) => Some(dt.with_timezone(&chrono::Local)),
        delharc::header::TimestampResult::None => None,
    }
}

pub fn list(path: &Path, ctx: &ReadCtx) -> Result<(Vec<Entry>, Option<String>, bool)> {
    let f = BufReader::with_capacity(128 * 1024, super::open_source(path)?);
    let mut rd = LhaDecodeReader::new(f).map_err(|_| broken())?;
    let mut entries = Vec::new();
    let mut i = 0usize;
    loop {
        let header = rd.header();
        let name = entry_name(header, ctx);
        if name.is_empty() {
            break;
        }
        let mut e = Entry::new(i, name);
        e.is_dir = header.is_directory();
        e.size = header.original_size;
        e.packed = header.compressed_size;
        e.method = header
            .compression_method()
            .map(|m| format!("{m}"))
            .unwrap_or_else(|_| "Unknown".into());
        e.modified = mtime_of(header);
        if let Some(perm) = header.parse_unix_permissions() {
            e.attributes = Some(perm.bits() as u32);
        }
        entries.push(e);
        i += 1;
        // next_file skips the packed data without decoding it.
        if !rd.next_file().map_err(|_| broken())? {
            break;
        }
    }
    Ok((entries, None, false))
}

pub fn extract(info: &ArchiveInfo, plan: &ExtractPlan, job: &Job) -> Result<Stats> {
    let f = BufReader::with_capacity(128 * 1024, super::open_source(&info.path)?);
    let mut rd = LhaDecodeReader::new(f).map_err(|_| broken())?;
    let mut stats = Stats::default();
    loop {
        job.check()?;
        let name = entry_name(rd.header(), &info.ctx);
        if name.is_empty() {
            break;
        }
        let is_dir = rd.header().is_directory();
        let size = rd.header().original_size;
        let mtime = mtime_of(rd.header()).map(|d| d.timestamp());
        if plan.selects(&name) {
            job.file_started(&name, size);
            let out = save_stream(
                job,
                &plan.dest,
                &name,
                is_dir,
                size,
                mtime,
                plan.flat,
                plan.overwrite,
                Checked(&mut rd),
            );
            match out {
                Ok(SaveOutcome::Written(n)) => {
                    stats.files += 1;
                    stats.bytes += n;
                }
                Ok(SaveOutcome::Skipped) => stats.skipped += 1,
                Err(SzError::Broken(m)) => stats.warnings.push(m),
                Err(e) => return Err(e),
            }
        }
        if !rd.next_file().map_err(|_| broken())? {
            break;
        }
    }
    settle(stats)
}

/// Counts bytes for the progress display while testing.
struct ProgressSink<'a> {
    job: &'a Job,
}

impl std::io::Write for ProgressSink<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.job.is_cancelled() {
            return Err(std::io::Error::other("cancelled"));
        }
        self.job.add_bytes(buf.len() as u64);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub fn test(info: &ArchiveInfo, job: &Job) -> Result<Stats> {
    let f = BufReader::with_capacity(128 * 1024, super::open_source(&info.path)?);
    let mut rd = LhaDecodeReader::new(f).map_err(|_| broken())?;
    let mut stats = Stats::default();
    loop {
        job.check()?;
        let name = entry_name(rd.header(), &info.ctx);
        job.file_started(&name, rd.header().original_size);
        let n = read_checked(&mut rd, &mut ProgressSink { job }, &name);
        job.check()?;
        match n {
            Ok(n) => {
                stats.bytes += n;
                stats.files += 1;
                job.file_done();
            }
            Err(SzError::Broken(m)) => stats.warnings.push(m),
            Err(e) => return Err(e),
        }
        if !rd.next_file().map_err(|_| broken())? {
            break;
        }
    }
    settle(stats)
}

pub fn read_entry(info: &ArchiveInfo, name: &str) -> Result<Vec<u8>> {
    let f = BufReader::with_capacity(128 * 1024, super::open_source(&info.path)?);
    let mut rd = LhaDecodeReader::new(f).map_err(|_| broken())?;
    loop {
        let current = entry_name(rd.header(), &info.ctx);
        if current == name {
            let mut out = Vec::new();
            read_checked(&mut rd, &mut out, name)?;
            return Ok(out);
        }
        if !rd.next_file().map_err(|_| broken())? {
            break;
        }
    }
    Err(SzError::Format("Entry not found".into()))
}
