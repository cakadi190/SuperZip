//! Reading every supported format, recognising archives by content, and
//! coping with damaged ones.
//!
//! Most archives are put together here byte by byte; the few that need a
//! real compressor are in `tests/fixtures/formats/`, built by
//! `tools/make-format-fixtures.ps1`.

use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use superzip::engine::{self, CreatePlan, ExtractPlan, Job, Progress, ReadCtx};
use superzip::format::Format;
use superzip::SzError;

mod common;
use common::{crc32, rar5, Files};

/// The files in every archive here.
fn tree() -> Files {
    let numbers: String = (0..1500u32).map(|i| format!("{} ", i * i % 977)).collect();
    let mut x = 1u32;
    let noise = (0..3000)
        .map(|_| {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
            (x >> 16) as u8
        })
        .collect();
    vec![
        ("hello.txt", b"hello from superzip\n".to_vec()),
        ("docs/numbers.txt", numbers.into_bytes()),
        ("docs/empty.dat", Vec::new()),
        ("docs/deep/noise.bin", noise),
    ]
}

struct Temp(PathBuf);

impl Temp {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("sz_formats_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn file(&self, name: &str, data: &[u8]) -> PathBuf {
        let p = self.0.join(name);
        std::fs::write(&p, data).unwrap();
        p
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn job() -> Job {
    Job::new(Arc::new(Progress::default()))
}

fn ctx() -> ReadCtx {
    ReadCtx { auto_detect: true, ..Default::default() }
}

fn fixture(name: &str) -> Vec<u8> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/formats").join(name);
    let raw = std::fs::read(p).unwrap();
    if !name.ends_with(".iso.gz") {
        return raw;
    }
    let mut out = Vec::new();
    flate2::read::GzDecoder::new(&raw[..]).read_to_end(&mut out).unwrap();
    out
}

// ---------------------------------------------------------------------------
// Archive builders
// ---------------------------------------------------------------------------

fn tar(files: &Files) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    for (name, data) in files {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        h.set_mtime(1_700_000_000);
        b.append_data(&mut h, name, &data[..]).unwrap();
    }
    b.into_inner().unwrap()
}

fn cpio(files: &Files) -> Vec<u8> {
    let mut out = Vec::new();
    let trailer = ("TRAILER!!!", Vec::new());
    for (i, (name, data)) in files.iter().chain([&trailer]).enumerate() {
        let f = [i + 1, 0o100644, 0, 0, 1, 1_700_000_000, data.len(), 0, 0, 0, 0, name.len() + 1, 0];
        write!(out, "070701").unwrap();
        for v in f {
            write!(out, "{v:08X}").unwrap();
        }
        out.extend(name.as_bytes());
        out.push(0);
        out.resize(out.len().next_multiple_of(4), 0);
        out.extend(data);
        out.resize(out.len().next_multiple_of(4), 0);
    }
    out
}

fn ar(members: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut out = b"!<arch>\n".to_vec();
    for (name, data) in members {
        write!(out, "{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n", 1_700_000_000, 0, 0, 100644, data.len())
            .unwrap();
        out.extend(data);
        if data.len() % 2 == 1 {
            out.push(b'\n');
        }
    }
    out
}

fn rpm(files: &Files) -> Vec<u8> {
    let header = |tags: &[(u32, &str)]| {
        let (mut index, mut store) = (Vec::new(), Vec::new());
        for (tag, value) in tags {
            for v in [*tag, 6, store.len() as u32, 1] {
                index.extend(v.to_be_bytes());
            }
            store.extend(value.as_bytes());
            store.push(0);
        }
        let mut h = b"\x8e\xad\xe8\x01\0\0\0\0".to_vec();
        h.extend((tags.len() as u32).to_be_bytes());
        h.extend((store.len() as u32).to_be_bytes());
        h.extend(index);
        h.extend(store);
        h
    };
    let mut out = b"\xed\xab\xee\xdb\x03\0\0\0\0\x01".to_vec();
    out.resize(76, 0);
    out.extend([0, 1, 0, 5]);
    out.resize(96, 0);
    out.extend(header(&[(1000, "sig")]));
    out.resize(out.len().next_multiple_of(8), 0);
    out.extend(header(&[(1000, "demo"), (1124, "cpio"), (1125, "xz")]));
    out.extend(xz(&cpio(files)));
    out
}

/// LZSS as in ARJ method 4, using literals and one kind of match.
fn arj_fastest(data: &[u8]) -> Vec<u8> {
    let mut bits: Vec<bool> = Vec::new();
    let mut put = |v: usize, n: u32| (0..n).rev().for_each(|k| bits.push(v >> k & 1 != 0));
    let mut i = 0;
    while i < data.len() {
        // Three equal bytes 512 to 1535 back: length code 1, distance code 1.
        let back = (512..1536).find(|d| *d <= i && i + 3 <= data.len() && data[i - d..][..3] == data[i..][..3]);
        if let Some(d) = back {
            put(0b10_0, 3);
            put(0b10, 2);
            put(d - 1 - 512, 10);
            i += 3;
        } else {
            put(0, 1);
            put(data[i].into(), 8);
            i += 1;
        }
    }
    bits.chunks(8).map(|c| c.iter().enumerate().map(|(i, b)| u8::from(*b) << (7 - i)).sum()).collect()
}

/// `-lh7-` data for `data`, which ARJ methods 1 to 3 share.
fn lh7(data: &[u8]) -> Vec<u8> {
    let dir = Temp::new("lh7");
    let src = dir.file("x.txt", data);
    let plan = CreatePlan { format: Format::Lzh, level: 9, target: dir.0.join("x.lzh"), ..Default::default() };
    let inputs = engine::build_inputs(&[src], &[]).unwrap();
    engine::create(&plan, &inputs, &job()).unwrap();
    let z = std::fs::read(&plan.target).unwrap();
    assert_eq!(&z[2..7], b"-lh7-");
    let header = usize::from(z[0]) | usize::from(z[1]) << 8;
    let size = u32::from_le_bytes(z[7..11].try_into().unwrap()) as usize;
    z[header..header + size].to_vec()
}

fn arj(files: &Files) -> Vec<u8> {
    let header = |fields: &[u8], name: &str| {
        let mut basic = vec![fields.len() as u8 + 1];
        basic.extend(fields);
        basic.extend(name.as_bytes());
        basic.extend([0, 0]);
        let mut h = vec![0x60, 0xea];
        h.extend((basic.len() as u16).to_le_bytes());
        h.extend(&basic);
        h.extend(crc32(&basic).to_le_bytes());
        h.extend([0, 0]);
        h
    };
    let mut main = vec![11, 1, 2, 0x10, 0, 2, 0];
    main.resize(29, 0);
    let mut out = header(&main, "test.arj");
    for (i, (name, data)) in files.iter().enumerate() {
        let (method, packed) = match i {
            1 => (1, lh7(data)),
            3 => (4, arj_fastest(data)),
            _ => (0, data.clone()),
        };
        let mut f = vec![11, 1, 2, 0x10, method, 0, 0];
        for v in [0x576f_6000, packed.len() as u32, data.len() as u32, crc32(data)] {
            f.extend(v.to_le_bytes());
        }
        f.extend([0, 0, 0x20, 0, 0, 0]);
        out.extend(header(&f, name));
        out.extend(packed);
    }
    out.extend([0x60, 0xea, 0, 0]);
    out
}

/// RAR 2.9 to 4 without compression.
fn rar4(files: &Files) -> Vec<u8> {
    let block = |body: Vec<u8>| {
        let mut b = (crc32(&body) as u16).to_le_bytes().to_vec();
        b.extend(body);
        b
    };
    let mut out = b"Rar!\x1a\x07\0".to_vec();
    out.extend(block(vec![0x73, 0, 0, 13, 0, 0, 0, 0, 0, 0, 0]));
    for (name, data) in files {
        let name = name.replace('/', "\\");
        let mut b = vec![0x74, 0, 0x80];
        b.extend((32 + name.len() as u16).to_le_bytes());
        b.extend((data.len() as u32).to_le_bytes());
        b.extend((data.len() as u32).to_le_bytes());
        b.push(2); // Windows
        b.extend(crc32(data).to_le_bytes());
        b.extend(0x576f_6000u32.to_le_bytes());
        b.extend([29, 0x30]);
        b.extend((name.len() as u16).to_le_bytes());
        b.extend(0x20u32.to_le_bytes());
        b.extend(name.as_bytes());
        out.extend(block(b));
        out.extend(data);
    }
    out.extend([0xc4, 0x3d, 0x7b, 0, 0x40, 7, 0]);
    out
}

/// A cabinet without compression.
fn cab(files: &[(&str, &[u8])]) -> Vec<u8> {
    let data: Vec<u8> = files.iter().flat_map(|f| f.1).copied().collect();
    let blocks: Vec<&[u8]> = data.chunks(0x8000).collect();
    let entries: Vec<u8> = {
        let (mut out, mut at) = (Vec::new(), 0u32);
        for (name, data) in files {
            out.extend((data.len() as u32).to_le_bytes());
            out.extend(at.to_le_bytes());
            out.extend([0, 0, 0x6f, 0x57, 0, 0x60, 0x20, 0]);
            out.extend(name.as_bytes());
            out.push(0);
            at += data.len() as u32;
        }
        out
    };
    let first_data = 36 + 8 + entries.len() as u32;
    let total = first_data + data.len() as u32 + 8 * blocks.len() as u32;
    let mut out = b"MSCF\0\0\0\0".to_vec();
    for v in [total, 0, 36 + 8, 0] {
        out.extend(v.to_le_bytes());
    }
    out.extend([3, 1, 1, 0]);
    for v in [files.len() as u16, 0, 0, 0] {
        out.extend(v.to_le_bytes());
    }
    out.extend(first_data.to_le_bytes());
    out.extend((blocks.len() as u16).to_le_bytes());
    out.extend([0, 0]);
    out.extend(entries);
    for b in blocks {
        out.extend([0; 4]);
        out.extend((b.len() as u16).to_le_bytes());
        out.extend((b.len() as u16).to_le_bytes());
        out.extend(b);
    }
    out
}

/// An installer database whose files sit in a cabinet inside it.
fn installer(files: &Files) -> Vec<u8> {
    use msi::{Column, Insert, Value};
    let mut p = msi::Package::create(msi::PackageType::Installer, Cursor::new(Vec::new())).unwrap();
    let key = |n: &str| Column::build(n).primary_key().id_string(72);
    let id = |n: &str| Column::build(n).id_string(72);
    let text = |n: &str| Column::build(n).nullable().text_string(255);
    p.create_table("Directory", vec![key("Directory"), text("Directory_Parent"), text("DefaultDir")]).unwrap();
    p.create_table("Component", vec![key("Component"), id("Directory_")]).unwrap();
    p.create_table(
        "File",
        vec![
            key("File"),
            id("Component_"),
            text("FileName"),
            Column::build("FileSize").int32(),
            Column::build("Sequence").int16(),
        ],
    )
    .unwrap();
    p.create_table(
        "Media",
        vec![Column::build("DiskId").primary_key().int16(), Column::build("LastSequence").int16(), text("Cabinet")],
    )
    .unwrap();
    let s = |v: &str| Value::Str(v.into());
    p.insert_rows(
        Insert::into("Directory")
            .row(vec![s("TARGETDIR"), Value::Null, s("SourceDir")])
            .row(vec![s("ROOT"), s("TARGETDIR"), s(".")])
            .row(vec![s("DOCS"), s("ROOT"), s("docs")])
            .row(vec![s("DEEP"), s("DOCS"), s("DEEP~1|deep")]),
    )
    .unwrap();
    let mut packed = Vec::new();
    for (i, (name, data)) in files.iter().enumerate() {
        let (dir, base) = match name.rsplit_once('/') {
            None => ("ROOT", *name),
            Some(("docs", b)) => ("DOCS", b),
            Some((_, b)) => ("DEEP", b),
        };
        let (c, f) = (format!("c{i}"), format!("f{i}"));
        p.insert_rows(Insert::into("Component").row(vec![s(&c), s(dir)])).unwrap();
        p.insert_rows(Insert::into("File").row(vec![
            s(&f),
            s(&c),
            s(&format!("SHORT{i}~1.TXT|{base}")),
            Value::Int(data.len() as i32),
            Value::Int(i as i32 + 1),
        ]))
        .unwrap();
        packed.push((f, data));
    }
    p.insert_rows(Insert::into("Media").row(vec![Value::Int(1), Value::Int(files.len() as i32), s("#files.cab")]))
        .unwrap();
    let list: Vec<(&str, &[u8])> = packed.iter().map(|(n, d)| (n.as_str(), d.as_slice())).collect();
    p.write_stream("files.cab").unwrap().write_all(&cab(&list)).unwrap();
    p.into_inner().unwrap().into_inner()
}

fn lzh(files: &Files) -> Vec<u8> {
    let dir = Temp::new("lzh");
    let root = dir.0.join("in");
    for (name, data) in files {
        let p = root.join(name);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, data).unwrap();
    }
    let plan = CreatePlan { format: Format::Lzh, target: dir.0.join("x.lzh"), ..Default::default() };
    let inputs = engine::build_inputs(&[root.join("hello.txt"), root.join("docs")], &[]).unwrap();
    engine::create(&plan, &inputs, &job()).unwrap();
    std::fs::read(&plan.target).unwrap()
}

fn zip(files: &Files) -> Vec<u8> {
    let mut z = zip::ZipWriter::new(Cursor::new(Vec::new()));
    for (name, data) in files {
        z.start_file(*name, zip::write::SimpleFileOptions::default()).unwrap();
        z.write_all(data).unwrap();
    }
    z.finish().unwrap().into_inner()
}

fn gz(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), Default::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn bz2(data: &[u8]) -> Vec<u8> {
    let mut e = bzip2::write::BzEncoder::new(Vec::new(), Default::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn xz(data: &[u8]) -> Vec<u8> {
    let mut e = xz2::write::XzEncoder::new(Vec::new(), 6);
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn lzma(data: &[u8]) -> Vec<u8> {
    let options = xz2::stream::LzmaOptions::new_preset(6).unwrap();
    let stream = xz2::stream::Stream::new_lzma_encoder(&options).unwrap();
    let mut e = xz2::write::XzEncoder::new_stream(Vec::new(), stream);
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn lzip(data: &[u8]) -> Vec<u8> {
    // Preset 6 uses an 8 MB (1 << 23) dictionary.
    let mut out = b"LZIP\x01\x17".to_vec();
    out.extend(&lzma(data)[13..]);
    out.extend(crc32(data).to_le_bytes());
    out.extend((data.len() as u64).to_le_bytes());
    out.extend((out.len() as u64 + 8).to_le_bytes());
    out
}

fn lz4(data: &[u8]) -> Vec<u8> {
    let mut e = lz4_flex::frame::FrameEncoder::new(Vec::new());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn brotli(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut e = brotli::CompressorWriter::new(&mut out, 4096, 5, 20);
        e.write_all(data).unwrap();
    }
    out
}

type Archives = Vec<(&'static str, Format, Vec<u8>)>;

/// One archive of `tree()` per format: name, format, contents.
fn archives() -> Archives {
    static ONCE: std::sync::OnceLock<Archives> = std::sync::OnceLock::new();
    ONCE.get_or_init(build_archives).clone()
}

fn build_archives() -> Archives {
    let t = tree();
    let tarball = tar(&t);
    vec![
        ("a.rar", Format::Rar5, rar5(&t)),
        ("a4.rar", Format::Rar4, rar4(&t)),
        ("a.zip", Format::Zip, zip(&t)),
        ("a.tar", Format::Tar, tarball.clone()),
        ("a.tar.gz", Format::Tgz, gz(&tarball)),
        ("a.tar.bz2", Format::Tbz2, bz2(&tarball)),
        ("a.tar.xz", Format::Txz, xz(&tarball)),
        ("a.tar.zst", Format::Tzst, zstd::encode_all(&tarball[..], 3).unwrap()),
        ("a.tar.lzma", Format::TarLzma, lzma(&tarball)),
        ("a.tar.lz", Format::TarLz, lzip(&tarball)),
        ("a.tar.lz4", Format::TarLz4, lz4(&tarball)),
        ("a.tar.br", Format::TarBr, brotli(&tarball)),
        ("a.tar.Z", Format::TarZ, fixture("compress.tar.Z")),
        ("v7.tgz", Format::Tgz, fixture("v7.tar.gz")),
        ("mszip.cab", Format::Cab, fixture("mszip.cab")),
        ("lzx.cab", Format::Cab, fixture("lzx.cab")),
        ("none.cab", Format::Cab, fixture("none.cab")),
        ("new.cpio", Format::Cpio, cpio(&t)),
        ("old.cpio", Format::Cpio, fixture("old.cpio")),
        ("a.rpm", Format::Rpm, rpm(&t)),
        ("a.arj", Format::Arj, arj(&t)),
        ("udf102.iso", Format::Iso, fixture("udf102.iso.gz")),
        ("udf250.iso", Format::Iso, fixture("udf250.iso.gz")),
        ("a.msi", Format::Msi, installer(&t)),
        ("a.lzh", Format::Lzh, lzh(&t)),
        (
            "a.deb",
            Format::Deb,
            ar(&[
                ("debian-binary", b"2.0\n".to_vec()),
                ("control.tar.gz", gz(&tar(&vec![("control", b"Package: demo\n".to_vec())]))),
                ("data.tar.xz", xz(&tarball)),
            ]),
        ),
    ]
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// Open, test, read and extract one archive and compare with `tree()`.
fn check(dir: &Temp, path: &Path, format: Format, label: &str) {
    assert_eq!(Format::detect(path), format, "{label}");
    let info = engine::open(path, &ctx()).unwrap_or_else(|e| panic!("{label}: {e}"));
    assert_eq!(info.format, format, "{label}");
    let tested = engine::test(&info, &job()).unwrap_or_else(|e| panic!("{label}: {e}"));
    assert_eq!(tested.warnings, Vec::<String>::new(), "{label}");
    let out = dir.0.join(format!("{label}.out"));
    let stats = engine::extract(&info, &ExtractPlan::all_to(&out), &job()).unwrap();
    assert_eq!(stats.warnings, Vec::<String>::new(), "{label}");
    for (name, data) in tree() {
        let e = info.find(name).unwrap_or_else(|| panic!("{label}: {name} missing: {:?}", info.entry_names()));
        assert!(!e.is_dir, "{label}: {name}");
        assert!(engine::read_entry(&info, name).unwrap() == data, "{label}: {name} reads differently");
        let disk = std::fs::read(out.join(name)).unwrap_or_else(|e| panic!("{label}: {name}: {e}"));
        assert!(disk == data, "{label}: {name} extracted differently");
    }
}

#[test]
fn every_format_reads_back() {
    let dir = Temp::new("read");
    for (name, format, data) in archives() {
        let path = dir.file(name, &data);
        check(&dir, &path, format, name);
    }
}

#[test]
fn contents_win_over_the_file_name() {
    let dir = Temp::new("names");
    for (name, format, data) in archives() {
        // Nothing in a Brotli stream says what it is.
        if format == Format::TarBr {
            continue;
        }
        for wrong in ["download", "wrong.rar", "wrong.zip", "wrong.7z", "photo.jpg"] {
            let path = dir.file(wrong, &data);
            assert_eq!(Format::detect(&path), format, "{name} as {wrong}");
            let info = engine::open(&path, &ctx()).unwrap_or_else(|e| panic!("{name} as {wrong}: {e}"));
            assert_eq!(engine::read_entry(&info, "hello.txt").unwrap(), tree()[0].1, "{name} as {wrong}");
        }
    }
    let path = dir.file("not-an-archive.rar", b"<html>404 Not Found</html>");
    assert!(engine::open(&path, &ctx()).is_err());
}

#[test]
fn split_files_are_joined() {
    let dir = Temp::new("split");
    for (name, format, data) in archives() {
        if matches!(format, Format::Rar5 | Format::Rar4 | Format::TarBr) {
            continue;
        }
        let mut first = None;
        for (i, part) in data.chunks(data.len() / 3 + 1).enumerate() {
            let p = dir.file(&format!("{name}.{:03}", i + 1), part);
            first.get_or_insert(p);
        }
        let info = engine::open(&first.unwrap(), &ctx()).unwrap_or_else(|e| panic!("{name}.001: {e}"));
        for (n, want) in tree() {
            assert!(engine::read_entry(&info, n).unwrap() == want, "{name}.001: {n}");
        }
    }
}

#[test]
fn self_extracting_programs_open() {
    let dir = Temp::new("sfx");
    let mut stub = vec![0u8; 40_000];
    stub[..2].copy_from_slice(b"MZ");
    stub[0x3c] = 0x80;
    stub[0x80..0x84].copy_from_slice(b"PE\0\0");
    // A signature on its own must not be taken for an archive.
    stub[9000..9004].copy_from_slice(b"PK\x03\x04");
    stub[9100..9104].copy_from_slice(b"MSCF");
    stub[9200..9206].copy_from_slice(b"7z\xbc\xaf\x27\x1c");
    let t = tree();
    for (name, data) in [("rar5", rar5(&t)), ("rar4", rar4(&t)), ("cab", fixture("lzx.cab")), ("zip", zip(&t))] {
        let path = dir.file(&format!("{name}.exe"), &[stub.clone(), data].concat());
        let info = engine::open(&path, &ctx()).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(engine::read_entry(&info, "hello.txt").unwrap(), t[0].1, "{name}");
        assert!(engine::test(&info, &job()).unwrap().warnings.is_empty(), "{name}");
    }
    stub[9300..9308].copy_from_slice(b"Rar!\x1a\x07\x01\0");
    let path = dir.file("plain.exe", &stub);
    let e = engine::open(&path, &ctx()).err().expect("not an archive");
    assert!(matches!(e, SzError::Format(_)), "{e:?}");
}

/// One bad file is reported and the others still come out.
#[test]
fn damage_does_not_stop_the_rest() {
    let dir = Temp::new("damage");
    let t = tree();
    let made = |name: &str| archives().into_iter().find(|a| a.0 == name).unwrap().2;
    for (name, mut data) in [
        ("a.rar", made("a.rar")),
        ("a4.rar", made("a4.rar")),
        ("a.arj", made("a.arj")),
        ("a.zip", {
            let mut z = zip::ZipWriter::new(Cursor::new(Vec::new()));
            let stored = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
            for (n, d) in &t {
                z.start_file(*n, stored).unwrap();
                z.write_all(d).unwrap();
            }
            z.finish().unwrap().into_inner()
        }),
    ] {
        let at = data.windows(5).position(|w| w == b"hello").unwrap();
        // The first hit may be the file name; the contents come after it.
        let at = at + 5 + data[at + 5..].windows(10).position(|w| w == b"hello from").unwrap();
        data[at] ^= 0x20;
        let path = dir.file(name, &data);
        let info = engine::open(&path, &ctx()).unwrap();
        let tested = engine::test(&info, &job()).unwrap();
        assert_eq!(tested.warnings.len(), 1, "{name}: {:?}", tested.warnings);
        assert!(tested.warnings[0].contains("hello.txt"), "{name}: {:?}", tested.warnings);
        let out = dir.0.join(format!("{name}.out"));
        let stats = engine::extract(&info, &ExtractPlan::all_to(&out), &job()).unwrap();
        assert_eq!(stats.warnings.len(), 1, "{name}: {:?}", stats.warnings);
        assert!(!out.join("hello.txt").exists(), "{name}: the damaged file was kept");
        for (n, want) in &t[1..] {
            assert!(&std::fs::read(out.join(n)).unwrap() == want, "{name}: {n}");
        }
    }
}

/// "This file came from the internet" carries over to what is unpacked.
#[test]
fn download_mark_is_kept() {
    let dir = Temp::new("zone");
    let mark = |p: &Path| {
        let mut ads = p.as_os_str().to_os_string();
        ads.push(":Zone.Identifier");
        std::fs::read_to_string(ads).ok()
    };
    for (name, _, data) in archives() {
        let path = dir.file(name, &data);
        let info = engine::open(&path, &ctx()).unwrap();
        let out = dir.0.join("local");
        let mut plan = ExtractPlan::all_to(&out);
        plan.overwrite = superzip::settings::OverwritePolicy::Overwrite;
        engine::extract(&info, &plan, &job()).unwrap();
        assert_eq!(mark(&out.join("hello.txt")), None, "{name}");
        engine::set_zone(&path, 3);
        if mark(&path).is_none() {
            eprintln!("no alternate data streams here, skipped");
            return;
        }
        plan.dest = dir.0.join("internet");
        engine::extract(&info, &plan, &job()).unwrap();
        for (n, _) in tree() {
            let m = mark(&plan.dest.join(n)).unwrap_or_default();
            assert!(m.contains("ZoneId=3"), "{name}: {n}: {m:?}");
        }
        // Editing writes a new file, which came from there just as much.
        if engine::can_modify(&info) {
            engine::rename_entry(&info, "hello.txt", "renamed.txt", &job()).unwrap();
            assert!(mark(&path).unwrap_or_default().contains("ZoneId=3"), "{name}: edited");
        }
    }
}

/// Broken archives may fail, but never crash or hang: release builds abort
/// on a panic, which would close the whole program.
///
/// Set `SUPERZIP_DAMAGE_DIR` to try the files of a folder as well, and
/// `SUPERZIP_DAMAGE_ROUNDS` for more rounds.
#[test]
fn damaged_archives_never_panic() {
    let dir = Temp::new("fuzz");
    let rounds: u32 = std::env::var("SUPERZIP_DAMAGE_ROUNDS").ok().and_then(|v| v.parse().ok()).unwrap_or(40);
    let mut list: Vec<(String, Vec<u8>)> =
        archives().into_iter().map(|(n, _, d)| (n.to_string(), d)).collect();
    if let Ok(extra) = std::env::var("SUPERZIP_DAMAGE_DIR") {
        list.clear();
        for e in std::fs::read_dir(extra).unwrap().flatten().filter(|e| e.path().is_file()) {
            list.push((e.file_name().to_string_lossy().into_owned(), std::fs::read(e.path()).unwrap()));
        }
    }
    let next = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| loop {
                let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let Some((name, good)) = list.get(i) else { break };
                damage_one(&dir, i, name, good, rounds);
            });
        }
    });
}

fn damage_one(dir: &Temp, index: usize, name: &str, good: &[u8], rounds: u32) {
    let mut x = 0x9e37_79b9u32 ^ (index as u32 + 1);
    let mut rand = |below: usize| {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        x as usize % below.max(1)
    };
    let sub = Temp::new(&format!("fuzz_{index}"));
    for round in 0..rounds {
        let mut bad = good.to_vec();
        match round % 4 {
            0 => bad.truncate(rand(good.len())),
            // Headers are near the ends and small; hit them more often.
            1 => {
                for _ in 0..1 + rand(4) {
                    let at = rand(good.len().min(512));
                    bad[at] = [0, 0xff, 0x80, 0x7f, rand(256) as u8][rand(5)];
                }
            }
            2 => {
                for _ in 0..1 + rand(12) {
                    let at = rand(good.len());
                    bad[at] = rand(256) as u8;
                }
            }
            _ => {
                let at = good.len() - 1 - rand(good.len().min(1024));
                bad[at] ^= 1 << rand(8);
                let at = rand(good.len().saturating_sub(4));
                bad[at..at + 4].fill([0, 0xff][rand(2)]);
            }
        }
        let path = sub.file(name, &bad);
        let start = std::time::Instant::now();
        let run = std::panic::catch_unwind(|| {
            if let Ok(info) = engine::open(&path, &ctx()) {
                let _ = engine::test(&info, &job());
                if let Some(e) = info.entries.iter().find(|e| !e.is_dir) {
                    let _ = engine::read_entry(&info, &e.name);
                }
            }
        });
        if run.is_err() || start.elapsed().as_secs() > 20 {
            let keep = std::env::temp_dir().join(format!("sz_damage_{round}_{name}"));
            std::fs::write(&keep, &bad).unwrap();
            panic!("{name}, round {round}: crashed or hung, kept as {}", keep.display());
        }
    }
    let _ = dir;
}
