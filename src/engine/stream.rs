//! Single stream compressors: gz, bz2, xz, zst and read-only ones, plus
//! files cut into numbered pieces.

use std::fs::File;
use std::io::{BufReader, BufWriter, Cursor, Read, Seek, SeekFrom, Write};
use std::path::Path;

use super::codec::Codec;
use super::members::{le32, le64, local_time, Visit};
use super::volreader::ReadSeek;
use super::{CreatePlan, InputFile, Job, Result, Stats};
use crate::format::{strip_volume_suffix, Format};
use crate::model::Entry;
use crate::SzError;

/// The one file inside, visited like an archive member.
pub(super) fn walk(path: &Path, format: Format, visit: &mut Visit) -> Result<()> {
    let codec = format.codec().unwrap_or(Codec::Plain);
    let mut src = super::open_source(path)?;
    let (name, mtime) = match codec {
        Codec::Gzip => gzip_header(&mut src).unwrap_or_default(),
        _ => Default::default(),
    };
    let mut e = Entry::new(0, name.unwrap_or_else(|| stem(path, format)));
    e.size = known_size(&mut src, codec).unwrap_or(0);
    e.packed = src.seek(SeekFrom::End(0))?;
    e.method = codec.label().into();
    e.modified = mtime.and_then(|t| local_time(t.into())).or_else(|| {
        let t = std::fs::metadata(path).and_then(|m| m.modified()).ok()?;
        Some(chrono::DateTime::<chrono::Local>::from(t))
    });
    src.seek(SeekFrom::Start(0))?;
    let mut data = codec.decoder(src)?;
    visit(e, &mut data).map(|_| ())
}

/// The name without the compressor's extension: "a.txt.xz" -> "a.txt".
fn stem(path: &Path, format: Format) -> String {
    let base = strip_volume_suffix(path).unwrap_or_else(|| path.to_path_buf());
    let name = if format == Format::Split { base.file_name() } else { base.file_stem() };
    name.map_or_else(|| "data".into(), |s| s.to_string_lossy().into_owned())
}

/// Optional name and time in a gzip header.
fn gzip_header(r: &mut dyn ReadSeek) -> Option<(Option<String>, Option<u32>)> {
    let mut head = Vec::with_capacity(4096);
    r.seek(SeekFrom::Start(0)).ok()?;
    r.take(4096).read_to_end(&mut head).ok()?;
    if head.len() < 10 || head[..2] != [0x1f, 0x8b] {
        return None;
    }
    let (flags, time) = (head[3], le32(&head, 4));
    let mut at = 10;
    if flags & 0x04 != 0 {
        at += 2 + u16::from_le_bytes([*head.get(at)?, *head.get(at + 1)?]) as usize;
    }
    let name = (flags & 0x08 != 0)
        .then(|| head.get(at..)?.split(|&b| b == 0).next())
        .flatten()
        .map(|raw| super::text::decode_name(raw, false, None, true))
        // The name is one of a file, not a path to follow.
        .and_then(|n| n.rsplit(['/', '\\']).next().map(str::to_string))
        .filter(|n| !n.is_empty() && n != "." && n != "..");
    Some((name, (time != 0).then_some(time)))
}

/// Unpacked size where the format records it.
fn known_size(r: &mut dyn ReadSeek, codec: Codec) -> Option<u64> {
    let len = r.seek(SeekFrom::End(0)).ok()?;
    let at = |r: &mut dyn ReadSeek, pos: u64, n: usize| -> Option<Vec<u8>> {
        let mut b = vec![0u8; n];
        r.seek(SeekFrom::Start(pos)).ok()?;
        r.read_exact(&mut b).ok()?;
        Some(b)
    };
    match codec {
        Codec::Plain => Some(len),
        // The size modulo 2^32, in the last four bytes.
        Codec::Gzip => at(r, len.checked_sub(4).filter(|&p| p >= 14)?, 4).map(|b| le32(&b, 0).into()),
        Codec::Xz => xz_size(r, len),
        Codec::Zstd => {
            let head = at(r, 0, len.min(18) as usize)?;
            zstd::zstd_safe::get_frame_content_size(&head).ok().flatten()
        }
        Codec::Lzma => Some(le64(&at(r, 5, 8)?, 0)).filter(|&n| n != u64::MAX),
        // Every member ends with its unpacked and packed size.
        Codec::Lzip => {
            let (mut end, mut total) = (len, 0u64);
            while end > 0 {
                let b = at(r, end.checked_sub(16)?, 16)?;
                total = total.checked_add(le64(&b, 0))?;
                end = end.checked_sub(le64(&b, 8)).filter(|_| le64(&b, 8) > 0)?;
            }
            Some(total)
        }
        Codec::Lz4 => {
            let head = at(r, 0, 14)?;
            (head[4] & 0x08 != 0).then(|| le64(&head, 6))
        }
        Codec::Bzip2 | Codec::Compress | Codec::Brotli => None,
    }
}

/// Add up the block sizes in the index at the end of every xz stream.
fn xz_size(r: &mut dyn ReadSeek, len: u64) -> Option<u64> {
    let (mut end, mut total) = (len, 0u64);
    while end > 0 {
        let mut foot = [0u8; 12];
        r.seek(SeekFrom::Start(end.checked_sub(12)?)).ok()?;
        r.read_exact(&mut foot).ok()?;
        if foot[8..] == [0; 4] {
            end -= 4; // padding between streams
            continue;
        }
        if &foot[10..] != b"YZ" {
            return None;
        }
        let index_len = (u64::from(le32(&foot, 4)) + 1) * 4;
        let index_at = end.checked_sub(12 + index_len)?;
        r.seek(SeekFrom::Start(index_at)).ok()?;
        let mut index = BufReader::new((&mut *r).take(index_len)).bytes().map_while(|b| b.ok());
        let mut number = || {
            let mut n = 0u64;
            for shift in (0..63).step_by(7) {
                let b = index.next()?;
                n |= u64::from(b & 0x7f) << shift;
                if b & 0x80 == 0 {
                    return Some(n);
                }
            }
            None
        };
        if number()? != 0 {
            return None;
        }
        let mut packed = 0u64;
        for _ in 0..number()? {
            packed = packed.checked_add(number()?.checked_add(3)? & !3)?;
            total = total.checked_add(number()?)?;
        }
        end = index_at.checked_sub(packed)?.checked_sub(12)?;
    }
    Some(total)
}

pub fn create(plan: &CreatePlan, inputs: &[InputFile], tmp: &Path, job: &Job) -> Result<Stats> {
    let files: Vec<&InputFile> = inputs.iter().filter(|i| !i.is_dir).collect();
    if files.len() != 1 {
        return Err(SzError::Format(
            "A .gz/.bz2/.xz/.zst archive can only hold one file".into(),
        ));
    }
    let input = files[0];
    job.file_started(&input.name, input.size);
    let src = File::open(&input.source)?;
    let out = BufWriter::with_capacity(256 * 1024, File::create(tmp)?);
    let level = plan.level.clamp(0, 9);

    let mut writer: Box<dyn Write> = match plan.format {
        Format::Gz => Box::new(flate2::write::GzEncoder::new(
            out,
            flate2::Compression::new(match level {
                0 => 0,
                1 => 1,
                2 => 3,
                3 => 5,
                4 | 5 => 6,
                6 => 7,
                7 => 8,
                _ => 9,
            }),
        )),
        Format::Bz2 => Box::new(bzip2::write::BzEncoder::new(
            out,
            bzip2::Compression::new(level.max(1) as u32),
        )),
        Format::Xz => Box::new(xz2::write::XzEncoder::new(out, level.max(1) as u32)),
        Format::Zst => Box::new(
            zstd::stream::write::Encoder::new(out, level as i32)
                .map_err(|e| SzError::Format(e.to_string()))?
                .auto_finish(),
        ),
        _ => return Err(SzError::Unsupported("Not a single stream format".into())),
    };

    let mut reader = BufReader::with_capacity(256 * 1024, src);
    let mut buf = vec![0u8; 256 * 1024];
    let mut written = 0u64;
    loop {
        job.check()?;
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n])?;
        written += n as u64;
        job.add_bytes(n as u64);
    }
    drop(writer);
    job.file_done();
    let mut stats = Stats::default();
    stats.files = 1;
    stats.bytes = written;
    let _ = Cursor::new(&input.name);
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{build_inputs, open as open_archive, ReadCtx};

    #[test]
    fn gz_roundtrip_keeps_name() {
        let dir = std::env::temp_dir().join("sz_gz_test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("note.txt");
        std::fs::write(&f, b"hello gzip").unwrap();
        let inputs = build_inputs(&[f.clone()], &[]).unwrap();
        let mut plan = CreatePlan::default();
        plan.format = Format::Gz;
        plan.target = dir.join("note.txt.gz");
        let job = Job::new(std::sync::Arc::new(super::super::Progress::default()));
        create(&plan, &inputs, &plan.target, &job).unwrap();
        let info = open_archive(&plan.target, &ReadCtx::default()).unwrap();
        assert_eq!(info.entries[0].name, "note.txt");
        assert_eq!(info.entries[0].size, 10);
        let data = crate::engine::read_entry(&info, "note.txt").unwrap();
        assert_eq!(data, b"hello gzip");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
