//! Archive formats, detection and capability matrix.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use crate::engine::codec::{is_tar_header, Codec};
use crate::engine::{ar, arj, cpio, msi, rpm, sfx};

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Format {
    Zip,
    ZipX,
    SevenZ,
    Rar4,
    Rar5,
    Tar,
    Tgz,
    Tbz2,
    Txz,
    Tzst,
    TarLzma,
    TarLz,
    TarZ,
    TarLz4,
    TarBr,
    Gz,
    Bz2,
    Xz,
    Zst,
    Lzma,
    Lz,
    Z,
    Lz4,
    Br,
    /// A file cut into `.001`, `.002`, …
    Split,
    Lzh,
    Cab,
    Iso,
    Alz,
    Egg,
    Zpaq,
    Arj,
    Ar,
    Cpio,
    Deb,
    Rpm,
    Msi,
    Unsupported,
}

/// What we can do with a format.
#[derive(Clone, Copy, Debug)]
pub struct Capability {
    pub read: bool,
    pub write: bool,
    /// Add / delete / rename single entries in place.
    pub modify: bool,
    /// Archive level comment.
    pub comment: bool,
    pub password: PasswordKind,
    pub split: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PasswordKind {
    None,
    /// AES-256 / AES-128 + legacy ZipCrypto on read.
    ZipAes,
    /// 7z AES-256 with optional header encryption.
    SevenZAes,
}

/// Single file compressors with their TAR counterparts.
const STREAMS: &[(Codec, Format, Format)] = &[
    (Codec::Gzip, Format::Gz, Format::Tgz),
    (Codec::Bzip2, Format::Bz2, Format::Tbz2),
    (Codec::Xz, Format::Xz, Format::Txz),
    (Codec::Zstd, Format::Zst, Format::Tzst),
    (Codec::Lzma, Format::Lzma, Format::TarLzma),
    (Codec::Lzip, Format::Lz, Format::TarLz),
    (Codec::Compress, Format::Z, Format::TarZ),
    (Codec::Lz4, Format::Lz4, Format::TarLz4),
    (Codec::Brotli, Format::Br, Format::TarBr),
];

impl Format {
    pub fn display_name(&self) -> &'static str {
        match self {
            Format::Zip => "ZIP",
            Format::ZipX => "ZIPX",
            Format::SevenZ => "7Z",
            Format::Rar4 => "RAR",
            Format::Rar5 => "RAR5",
            Format::Tar => "TAR",
            Format::Tgz => "TGZ",
            Format::Tbz2 => "TBZ",
            Format::Txz => "TXZ",
            Format::Tzst => "TZST",
            Format::TarLzma => "TAR.LZMA",
            Format::TarLz => "TAR.LZ",
            Format::TarZ => "TAR.Z",
            Format::TarLz4 => "TAR.LZ4",
            Format::TarBr => "TAR.BR",
            Format::Gz => "GZ",
            Format::Bz2 => "BZ2",
            Format::Xz => "XZ",
            Format::Zst => "ZST",
            Format::Lzma => "LZMA",
            Format::Lz => "LZ",
            Format::Z => "Z",
            Format::Lz4 => "LZ4",
            Format::Br => "BR",
            Format::Split => "001",
            Format::Lzh => "LZH",
            Format::Cab => "CAB",
            Format::Iso => "ISO",
            Format::Alz => "ALZ",
            Format::Egg => "EGG",
            Format::Zpaq => "ZPAQ",
            Format::Arj => "ARJ",
            Format::Ar => "AR",
            Format::Cpio => "CPIO",
            Format::Deb => "DEB",
            Format::Rpm => "RPM",
            Format::Msi => "MSI",
            Format::Unsupported => "Unknown",
        }
    }

    /// Primary extension used when creating.
    pub fn extension(&self) -> &'static str {
        match self {
            Format::Zip | Format::ZipX => "zip",
            Format::SevenZ => "7z",
            Format::Rar4 | Format::Rar5 => "rar",
            Format::Tar => "tar",
            Format::Tgz => "tgz",
            Format::Tbz2 => "tbz",
            Format::Txz => "txz",
            Format::Tzst => "tzst",
            Format::TarLzma => "tar.lzma",
            Format::TarLz => "tar.lz",
            Format::TarZ => "tar.Z",
            Format::TarLz4 => "tar.lz4",
            Format::TarBr => "tar.br",
            Format::Gz => "gz",
            Format::Bz2 => "bz2",
            Format::Xz => "xz",
            Format::Zst => "zst",
            Format::Lzma => "lzma",
            Format::Lz => "lz",
            Format::Z => "Z",
            Format::Lz4 => "lz4",
            Format::Br => "br",
            Format::Split => "001",
            Format::Lzh => "lzh",
            Format::Cab => "cab",
            Format::Iso => "iso",
            Format::Alz => "alz",
            Format::Egg => "egg",
            Format::Zpaq => "zpaq",
            Format::Arj => "arj",
            Format::Ar => "a",
            Format::Cpio => "cpio",
            Format::Deb => "deb",
            Format::Rpm => "rpm",
            Format::Msi => "msi",
            Format::Unsupported => "bin",
        }
    }

    pub fn capability(&self) -> Capability {
        use PasswordKind::*;
        let read_only = Capability {
            read: true,
            write: false,
            modify: false,
            comment: false,
            password: None,
            split: false,
        };
        match self {
            Format::Zip => Capability {
                read: true,
                write: true,
                modify: true,
                comment: true,
                password: ZipAes,
                split: true,
            },
            Format::ZipX => Capability {
                read: true,
                write: true,
                modify: true,
                comment: true,
                password: ZipAes,
                split: false,
            },
            Format::SevenZ => Capability {
                read: true,
                write: true,
                // Edits recompress the whole archive.
                modify: true,
                comment: false,
                password: SevenZAes,
                split: true,
            },
            Format::Tar
            | Format::Tgz
            | Format::Tbz2
            | Format::Txz
            | Format::Tzst
            | Format::Gz
            | Format::Bz2
            | Format::Xz
            | Format::Zst => Capability {
                write: true,
                // A .gz / .bz2 / .xz / .zst holds one file: nothing to edit.
                modify: !self.is_single_stream(),
                ..read_only
            },
            Format::Rar4 | Format::Rar5 => Capability {
                split: true,
                ..read_only
            },
            Format::Lzh => Capability {
                write: true,
                ..read_only
            },
            Format::Unsupported => Capability {
                read: false,
                ..read_only
            },
            _ => read_only,
        }
    }

    /// Formats offered by the "New Archive" dialog.
    pub const CREATABLE: &'static [Format] = &[
        Format::Zip,
        Format::ZipX,
        Format::SevenZ,
        Format::Tar,
        Format::Tgz,
        Format::Tbz2,
        Format::Txz,
        Format::Tzst,
        Format::Gz,
        Format::Bz2,
        Format::Xz,
        Format::Zst,
        Format::Lzh,
    ];

    /// A gz/bz2/xz/zst/… archive holds exactly one file.
    pub fn is_single_stream(&self) -> bool {
        *self == Format::Split || STREAMS.iter().any(|(_, single, _)| single == self)
    }

    /// True when the format is a tar wrapped in a compressor.
    pub fn is_tar_wrapped(&self) -> bool {
        STREAMS.iter().any(|(_, _, tar)| tar == self)
    }

    /// The compressor around a single file or TAR (`Plain` for a bare one).
    pub fn codec(&self) -> Option<Codec> {
        if matches!(self, Format::Tar | Format::Split) {
            return Some(Codec::Plain);
        }
        STREAMS
            .iter()
            .find(|(_, single, tar)| single == self || tar == self)
            .map(|(codec, ..)| *codec)
    }

    /// `Gz` -> `Tgz` and so on; anything else stays as it is.
    fn with_tar(self) -> Format {
        STREAMS
            .iter()
            .find(|(_, single, _)| *single == self)
            .map_or(self, |(_, _, tar)| *tar)
    }

    pub fn from_extension(ext: &str) -> Format {
        match ext.trim_start_matches('.').to_ascii_lowercase().as_str() {
            "zip" | "cbz" | "jar" | "apk" => Format::Zip,
            "zipx" => Format::ZipX,
            "7z" | "cb7" => Format::SevenZ,
            "rar" | "cbr" => Format::Rar5,
            "tar" | "cbt" => Format::Tar,
            "tgz" => Format::Tgz,
            "gz" | "gzip" => Format::Gz,
            "tbz" | "tbz2" => Format::Tbz2,
            "bz2" | "bzip2" => Format::Bz2,
            "txz" => Format::Txz,
            "xz" => Format::Xz,
            "tzst" => Format::Tzst,
            "zst" | "zstd" => Format::Zst,
            "lzma" => Format::Lzma,
            "lz" => Format::Lz,
            "tlz" => Format::TarLz,
            "z" => Format::Z,
            "taz" => Format::TarZ,
            "lz4" => Format::Lz4,
            "br" => Format::Br,
            "lzh" | "lha" => Format::Lzh,
            "cab" => Format::Cab,
            "iso" | "udf" => Format::Iso,
            "alz" => Format::Alz,
            "egg" => Format::Egg,
            "zpaq" => Format::Zpaq,
            "arj" => Format::Arj,
            "cpio" => Format::Cpio,
            "deb" | "udeb" => Format::Deb,
            "rpm" => Format::Rpm,
            "msi" | "msp" | "msm" => Format::Msi,
            "exe" => Format::Zip, // creating a self-extracting archive
            _ => Format::Unsupported,
        }
    }

    /// By file name, including double extensions ("x.tar.gz").
    fn from_name(name: &str) -> Format {
        let Some((stem, ext)) = name.rsplit_once('.') else {
            return Format::Unsupported;
        };
        let format = Format::from_extension(ext);
        if stem.to_ascii_lowercase().ends_with(".tar") {
            format.with_tar()
        } else {
            format
        }
    }

    /// Guess from the first bytes of a file.
    pub fn from_magic(head: &[u8]) -> Option<Format> {
        // "Cr24": a browser extension, which is a ZIP behind a signature.
        if [&b"PK\x03\x04"[..], b"PK\x05\x06", b"PK\x07\x08", b"PK00PK", b"Cr24"]
            .iter()
            .any(|m| head.starts_with(m))
        {
            return Some(Format::Zip);
        }
        if head.starts_with(sfx::SEVENZ_MAGIC) {
            return Some(Format::SevenZ);
        }
        if head.starts_with(sfx::RAR4_MAGIC) {
            return Some(Format::Rar4);
        }
        if head.starts_with(sfx::RAR5_MAGIC) {
            return Some(Format::Rar5);
        }
        if head.starts_with(b"MSCF") {
            return Some(Format::Cab);
        }
        if let Some(codec) = Codec::sniff(head) {
            return STREAMS.iter().find(|(c, ..)| *c == codec).map(|(_, single, _)| *single);
        }
        if ar::is_deb(head) {
            return Some(Format::Deb);
        }
        if head.starts_with(ar::MAGIC) {
            return Some(Format::Ar);
        }
        if head.starts_with(rpm::MAGIC) {
            return Some(Format::Rpm);
        }
        if head.starts_with(b"ALZ\x01") || head.starts_with(b"ALZ\x00") {
            return Some(Format::Alz);
        }
        // "EGGA", then the format version.
        if head.starts_with(b"EGGA") {
            return Some(Format::Egg);
        }
        if crate::engine::zpaq::has_signature(head) {
            return Some(Format::Zpaq);
        }
        if arj::is_arj(head) {
            return Some(Format::Arj);
        }
        if cpio::is_cpio(head) {
            return Some(Format::Cpio);
        }
        // "-lh5-" and friends after the size and checksum bytes.
        if head.len() > 20
            && matches!(&head[2..7], [b'-', b'l', b'h' | b'z', _, b'-'] | [b'-', b'p', b'm', _, b'-'])
            && head[20] <= 3
        {
            return Some(Format::Lzh);
        }
        is_tar_header(head).then_some(Format::Tar)
    }

    /// What the file is. Its content decides; the name only helps where the
    /// content cannot tell (formats without a signature, damaged files).
    pub fn detect(path: &Path) -> Format {
        let base = strip_volume_suffix(path);
        let name = |p: &Path| p.file_name().map(|n| n.to_string_lossy().into_owned());
        let by_name = Format::from_name(&name(base.as_deref().unwrap_or(path)).unwrap_or_default());
        let first = first_volume(path);
        let Ok(mut file) = File::open(&first) else {
            return by_name;
        };
        let format = sniff(&mut file, &first, by_name).unwrap_or(by_name);
        if is_numbered(path) {
            match format {
                // UnRAR cannot read a RAR cut by another program: join it.
                Format::Rar4 | Format::Rar5 => return Format::Split,
                Format::Unsupported if crate::engine::volreader::volume_list(path).len() > 1 => {
                    return Format::Split
                }
                _ => {}
            }
        }
        format
    }
}

/// Look at the content. `None` when it says nothing; `Unsupported` for a
/// file that certainly isn't an archive.
fn sniff(file: &mut File, path: &Path, by_name: Format) -> Option<Format> {
    let mut head = Vec::with_capacity(4096);
    file.by_ref().take(4096).read_to_end(&mut head).ok()?;

    match Format::from_magic(&head) {
        Some(Format::Zip) if by_name == Format::ZipX => return Some(Format::ZipX),
        Some(f) if f.is_single_stream() => {
            return Some(match holds_tar(file, f) {
                Some(true) => f.with_tar(),
                Some(false) => f,
                // Empty or damaged: trust "x.tar.gz".
                None if by_name == f.with_tar() => by_name,
                None => f,
            });
        }
        Some(f) => return Some(f),
        None => {}
    }
    if head.starts_with(b"MZ") {
        return Some(sfx::find(path).map_or(Format::Unsupported, |p| p.format));
    }
    if head.starts_with(msi::OLE_MAGIC) && (by_name == Format::Msi || msi::is_installer(path)) {
        return Some(Format::Msi);
    }
    // ISO 9660 and UDF: the first volume descriptor is in sector 16.
    let mut id = [0u8; 6];
    let seek = file.seek(SeekFrom::Start(16 * 2048));
    if seek.is_ok() && file.read_exact(&mut id).is_ok() && matches!(&id[1..], b"CD001" | b"BEA01") {
        return Some(Format::Iso);
    }
    // LZMA has no signature, but a header with the usual parameters whose
    // data unpacks is no coincidence.
    if let [0x5d, 0, 0, _, _, size @ .., 0] = &head[..head.len().min(14)] {
        let sane = size.len() == 8 && (size == [0xff; 8] || size[5..] == [0; 3]);
        match sane.then(|| holds_tar(file, Format::Lzma)).flatten() {
            Some(true) => return Some(Format::TarLzma),
            Some(false) => return Some(Format::Lzma),
            None => {}
        }
    }
    // No signature: only the name says what it is, maybe not that it's a TAR.
    if matches!(by_name, Format::Lzma | Format::Br) && holds_tar(file, by_name) == Some(true) {
        return Some(by_name.with_tar());
    }
    // ".tlz" is used for both LZMA formats; lzip has a signature.
    (by_name == Format::TarLz).then_some(Format::TarLzma)
}

/// Unpack the first block to see whether a compressed file is a TAR.
fn holds_tar(file: &mut File, format: Format) -> Option<bool> {
    file.seek(SeekFrom::Start(0)).ok()?;
    let mut block = Vec::with_capacity(512);
    let r = format.codec()?.decoder(file).ok()?;
    r.take(512).read_to_end(&mut block).ok()?;
    // Zeros could be the end mark of an empty TAR.
    block.iter().any(|&b| b != 0).then(|| is_tar_header(&block))
}

impl std::str::FromStr for Format {
    type Err = ();
    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        Ok(Format::from_extension(s))
    }
}

/// Whether files with this extension (lower case, no dot) are archives.
/// Programs are not, though some contain one.
pub fn is_archive_extension(ext: &str) -> bool {
    ext == "001" || ext != "exe" && Format::from_extension(ext) != Format::Unsupported
}

/// Whether dropping this file on the window should open it rather than
/// compress it. Office documents and e-books are ZIP files inside, but
/// people think of them as documents.
pub fn opens_as_archive(path: &Path) -> bool {
    const DOCUMENTS: &[&str] = &[
        "docx", "docm", "dotx", "dotm", "xlsx", "xlsm", "xltx", "xlsb", "pptx", "pptm", "potx", "ppsx",
        "vsdx", "odt", "ods", "odp", "odg", "ott", "ots", "otp", "epub", "kra", "sketch", "pages",
        "numbers", "key", "xd",
    ];
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
    !DOCUMENTS.contains(&ext.as_str()) && path.is_file() && Format::detect(path) != Format::Unsupported
}

/// The name without its archive extensions, for a folder to extract to:
/// `a.tar.gz` and `a.part1.rar` both give `a`. Never the name of the file
/// itself, which a folder next to it could not have.
pub fn folder_name(path: &Path) -> String {
    let name = path.file_name().map_or_else(|| "archive".into(), |s| s.to_string_lossy().into_owned());
    let mut stem = name.as_str();
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    // The longest chain is "a.tar.gz.001".
    for i in 0..3 {
        let Some((base, ext)) = stem.rsplit_once('.') else { break };
        let ext = ext.to_ascii_lowercase();
        let numbered = ext.len() == 3 && (digits(&ext) || matches!(ext.as_bytes()[0], b'r' | b'z' | b'a') && digits(&ext[1..]));
        let part = ["part", "vol"].iter().any(|p| ext.strip_prefix(p).is_some_and(digits));
        if base.is_empty() || !(is_archive_extension(&ext) || ext == "exe" || numbered && i == 0 || part) {
            break;
        }
        stem = base;
    }
    let mut stem = stem.trim_end_matches(['.', ' ']).to_string();
    if stem == name {
        // An archive under another name: "backup.dat", or no extension.
        stem = match name.rsplit_once('.') {
            Some((base, _)) if !base.is_empty() => base.to_string(),
            _ => format!("{name}_"),
        };
    }
    stem
}

/// `name.001`, `name.7z.002`, …
fn is_numbered(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.len() == 3 && e.bytes().all(|b| b.is_ascii_digit()) && e != "000")
}

/// The volume that starts with the archive's signature.
fn first_volume(path: &Path) -> PathBuf {
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
    let first = if is_numbered(path) {
        path.with_extension("001")
    } else if ext == "zip" || (ext.len() == 3 && strip_volume_suffix(path).is_some_and(|b| b.extension() == Some("zip".as_ref()))) {
        path.with_extension("z01")
    } else if ext != "rar" && crate::engine::rar::old_volume_rank(&ext).is_some() {
        path.with_extension("rar")
    } else {
        return path.to_path_buf();
    };
    if first.exists() {
        first
    } else {
        path.to_path_buf()
    }
}

/// `archive.z01`, `x.7z.001`, `x.part1.rar` -> the base archive path.
pub fn strip_volume_suffix(path: &Path) -> Option<PathBuf> {
    let name = path.file_name()?.to_string_lossy().to_string();
    let lower = name.to_ascii_lowercase();

    // name.001 / name.7z.001
    if let Some(dot) = lower.rfind('.') {
        let tail = &lower[dot + 1..];
        if tail.len() == 3 && tail.chars().all(|c| c.is_ascii_digit()) {
            let n: u32 = tail.parse().ok()?;
            if n >= 1 {
                let mut base = path.to_path_buf();
                let keep = &name[..dot];
                if let Some(dot2) = keep.rfind('.') {
                    let inner = keep[dot2 + 1..].to_ascii_lowercase();
                    if matches!(
                        inner.as_str(),
                        "7z" | "zip" | "rar" | "tar" | "cab" | "iso" | "alz" | "egg"
                    ) {
                        base.set_file_name(keep);
                        return Some(base);
                    }
                }
                // Bare .001: the real archive is "<stem>.7z" style; we simply
                // try to find a sibling with a known archive extension.
                for ext in ["7z", "zip", "rar", "tar", "cab", "iso"] {
                    let cand = path.with_extension(ext);
                    if cand.exists() {
                        return Some(cand);
                    }
                }
                base.set_file_name(keep);
                return Some(base);
            }
        }
    }

    // name.z01 .. name.z99 -> name.zip
    if let Some(dot) = lower.rfind('.') {
        let tail = &lower[dot + 1..];
        if tail.len() == 3 && tail.starts_with('z') && tail[1..].chars().all(|c| c.is_ascii_digit())
        {
            let mut p = path.to_path_buf();
            p.set_extension("zip");
            return Some(p);
        }
    }

    // name.r00 -> name.rar
    if let Some(dot) = lower.rfind('.') {
        let tail = &lower[dot + 1..];
        if tail.len() == 3 && tail.starts_with('r') && tail[1..].chars().all(|c| c.is_ascii_digit())
        {
            let mut p = path.to_path_buf();
            p.set_extension("rar");
            return Some(p);
        }
    }
    None
}

/// Extensions registered in the Open dialog and association list.
pub const KNOWN_EXTENSIONS: &[(&str, &str)] = &[
    ("zip", crate::tk!("ZIP archive")),
    ("zipx", crate::tk!("ZIPX archive")),
    ("7z", crate::tk!("7-Zip archive")),
    ("rar", crate::tk!("RAR archive")),
    ("tar", crate::tk!("TAR archive")),
    ("tgz", crate::tk!("Compressed TAR")),
    ("gz", crate::tk!("GZip compressed file")),
    ("tbz", crate::tk!("Compressed TAR")),
    ("bz2", crate::tk!("BZip2 compressed file")),
    ("xz", crate::tk!("XZ compressed file")),
    ("txz", crate::tk!("Compressed TAR")),
    ("zst", crate::tk!("Zstandard compressed file")),
    ("tzst", crate::tk!("Compressed TAR")),
    ("lzh", crate::tk!("LZH archive")),
    ("lha", crate::tk!("LHA archive")),
    ("cab", crate::tk!("Cabinet file")),
    ("iso", crate::tk!("Disc image")),
    ("alz", crate::tk!("ALZip archive")),
    ("egg", crate::tk!("ALZip archive")),
    ("zpaq", crate::tk!("ZPAQ archive")),
    ("arj", crate::tk!("ARJ archive")),
    ("cpio", crate::tk!("CPIO archive")),
    ("lzma", crate::tk!("LZMA compressed file")),
    ("lz", crate::tk!("LZIP compressed file")),
    ("tlz", crate::tk!("Compressed TAR")),
    ("lz4", crate::tk!("LZ4 compressed file")),
    ("br", crate::tk!("Brotli compressed file")),
    ("z", crate::tk!("Unix compressed file")),
    ("taz", crate::tk!("Compressed TAR")),
    ("msi", crate::tk!("Windows installer")),
    ("deb", crate::tk!("Debian package")),
    ("rpm", crate::tk!("RPM package")),
    ("jar", crate::tk!("Java archive")),
    ("apk", crate::tk!("Android app")),
    ("cbz", crate::tk!("Comic book archive")),
    ("cbr", crate::tk!("Comic book archive")),
    ("001", crate::tk!("Split archive")),
    ("exe", crate::tk!("Self-extracting archive")),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn magic_detect() {
        assert_eq!(Format::from_magic(b"PK\x03\x04xxxx"), Some(Format::Zip));
        assert_eq!(
            Format::from_magic(b"7z\xbc\xaf\x27\x1cxxxx"),
            Some(Format::SevenZ)
        );
        assert_eq!(Format::from_magic(b"\x1f\x8b\x08xxx"), Some(Format::Gz));
        assert_eq!(Format::from_magic(b"nope"), None);
        let mut zpaq = b"7kSt\xa0\x31\x83\xd3\x8c\xb2\x28\xb0\xd3zPQ\x02\x01".to_vec();
        assert_eq!(Format::from_magic(&zpaq), Some(Format::Zpaq));
        zpaq[4] = 0;
        assert_eq!(Format::from_magic(&zpaq), None);
        assert_eq!(Format::from_magic(b"zPQxxxx"), Some(Format::Zpaq));
        assert_eq!(Format::from_magic(b"zPQxxxx"), None);
    }

    #[test]
    fn folder_names() {
        for (file, folder) in [
            ("a.zip", "a"),
            ("a.tar.gz", "a"),
            ("a.tar.gz.001", "a"),
            ("a.part1.rar", "a"),
            ("a.part01.exe", "a"),
            ("a.r00", "a"),
            ("a.vol2.egg", "a"),
            ("a.7z.003", "a"),
            ("v1.2.3.zip", "v1.2.3"),
            ("build.2024.zip", "build.2024"),
            ("take.123.zip", "take.123"),
            ("Setup.exe", "Setup"),
            ("backup.dat", "backup"),
            ("download", "download_"),
            (".zip", ".zip_"),
        ] {
            assert_eq!(folder_name(Path::new(file)), folder, "{file}");
        }
    }

    #[test]
    fn volume_suffix() {
        let p = Path::new("/tmp/a.7z.001");
        assert_eq!(
            strip_volume_suffix(p).unwrap(),
            PathBuf::from("/tmp/a.7z")
        );
        let p = Path::new("/tmp/a.z03");
        assert_eq!(strip_volume_suffix(p).unwrap(), PathBuf::from("/tmp/a.zip"));
        assert!(strip_volume_suffix(Path::new("/tmp/a.zip")).is_none());
    }
}
