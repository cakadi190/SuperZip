//! `sz` — the SuperZip command line archiver.
//!
//! Single-letter commands with `-switch:value` options
//! (`sz x -o:dir archive.zip`).

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use superzip::engine::{
    self, ArchiveInfo, CreatePlan, EncKind, ExtractPlan, Job, Progress, ReadCtx, Stats,
};
use superzip::format::Format;
use superzip::model::format_size;
use superzip::settings::{parse_size, OverwritePolicy};

#[derive(Default)]
struct Opts {
    level: Option<u8>,
    method: Option<String>,
    recurse: bool,
    overwrite: Option<OverwritePolicy>,
    password: Option<String>,
    out_dir: Option<PathBuf>,
    format: Option<Format>,
    volume: Option<u64>,
    assume_yes: bool,
    flat: bool,
    sfx: bool,
    target: Option<String>,
    codepage: Option<String>,
}

fn usage() {
    println!(
        r#"SuperZip command line archiver (sz) {ver}

Usage:
  sz <command> [<switches>...] <archive> [<files>...] [<path_to_extract>]

<Commands>
  a : Add files to archive
  x : eXtract files with full pathname
  t : Test integrity of archive
  d : Delete files from archive
  c : Create new archive (or overwrite the existing file)
  e : Extract files without directory names
  l : List contents of archive
  v : Verbosely list contents of archive
  rn: Rename a file inside the archive (rn <archive> <old> <new>)

  <files> of x and e are names inside the archive: a file, a folder with
  everything in it, or a pattern such as *.jpg. Without any, everything is
  extracted. An existing folder on disk is taken for <path_to_extract>;
  use -o: to keep the two apart.

  The type of an archive is recognised by its contents, not its name.
  Damaged files are reported, the others are still extracted, and the exit
  code is 1.

<Switches>
  -             Stop switch scanning
  -l:<0...9>    Set compression level (0:store, 5:default, 9:maximal)
  -m:method     Set compression method
                (zip: deflate, zopfli; 7z: lzma2, ppmd, zstd, brotli, lz4)
  -r            Enable recursing subdirectories
  -r-           Disable recursion (default)
  -aoa          Overwrite all existing files without prompt
  -aos          Skip extracting of existing files
  -aou          Auto rename the extracting file
  -sfx:[name]   Create a self extracting archive
  -p:password   Set password
  -o:dir        Specify the target folder
  -y            Assume Yes on all queries
  -fmt:fmt      Specify the format of a new archive
                (zip, zipx, 7z, tar, tgz, tbz, txz, tzst, gz, bz2, xz, zst, lzh)
  -v:size       Specify the volume size (-v:1000000 -v:1440k -v:100MB ...)
  -target:auto  Extract to the target path smartly
  -target:name  Extract to an archive-name folder inside the target path
  -cp:codepage  Legacy code page (auto, 936, 932, 1252, ...)
"#,
        ver = superzip::APP_VERSION
    );
}

fn parse_switches(args: &[String]) -> (Opts, Vec<String>) {
    let mut o = Opts::default();
    let mut rest = Vec::new();
    let mut stop = false;
    for a in args {
        if stop || !a.starts_with('-') || a == "-" {
            rest.push(a.clone());
            if a == "-" {
                stop = true;
            }
            continue;
        }
        let lower = a.to_ascii_lowercase();
        if let Some(v) = lower.strip_prefix("-l:") {
            o.level = v.parse::<u8>().ok().map(|n| n.min(9));
        } else if let Some(v) = lower.strip_prefix("-m:") {
            o.method = Some(v.to_string());
        } else if a.len() > 3 && lower.starts_with("-p:") {
            o.password = Some(a[3..].to_string());
        } else if a.len() > 3 && lower.starts_with("-o:") {
            o.out_dir = Some(PathBuf::from(&a[3..]));
        } else if let Some(v) = lower.strip_prefix("-fmt:") {
            o.format = Some(Format::from_extension(v));
        } else if let Some(v) = lower.strip_prefix("-v:") {
            o.volume = parse_size(v);
        } else if let Some(v) = lower.strip_prefix("-cp:") {
            o.codepage = Some(v.to_string());
        } else if let Some(v) = lower.strip_prefix("-target:") {
            o.target = Some(v.to_string());
        } else if lower.starts_with("-sfx") {
            o.sfx = true;
        } else {
            match lower.as_str() {
                "-r" => o.recurse = true,
                "-r-" => o.recurse = false,
                "-aoa" => o.overwrite = Some(OverwritePolicy::Overwrite),
                "-aos" => o.overwrite = Some(OverwritePolicy::Skip),
                "-aou" => o.overwrite = Some(OverwritePolicy::Rename),
                "-y" => o.assume_yes = true,
                "-e" => o.flat = true,
                _ => eprintln!("warning: unknown switch {a}"),
            }
        }
    }
    (o, rest)
}

fn job_for(title: &str) -> (Job, Arc<Progress>) {
    let progress = Arc::new(Progress::default());
    if let Ok(mut t) = progress.title.lock() {
        *t = title.to_string();
    }
    (Job::new(progress.clone()), progress)
}

fn read_ctx(o: &Opts) -> ReadCtx {
    ReadCtx {
        password: o.password.clone(),
        encoding: o
            .codepage
            .as_deref()
            .and_then(superzip::engine::text::encoding_for),
        auto_detect: true,
        ignore_crc: false,
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" || args[0] == "/?" {
        usage();
        std::process::exit(if args.is_empty() { 1 } else { 0 });
    }
    let cmd = args[0].to_ascii_lowercase();
    let (opts, rest) = parse_switches(&args[1..]);
    if rest.is_empty() {
        usage();
        std::process::exit(1);
    }
    let archive = PathBuf::from(&rest[0]);
    let files: Vec<PathBuf> = rest[1..].iter().map(PathBuf::from).collect();
    let code = match cmd.as_str() {
        "l" | "v" => cmd_list(&archive, &opts, cmd == "v"),
        "x" | "e" => cmd_extract(&archive, &files, &opts, cmd == "e"),
        "t" => cmd_test(&archive, &opts),
        "a" | "c" => cmd_create(&archive, &files, &opts, cmd == "c"),
        "d" => cmd_delete(&archive, &files, &opts),
        "rn" => cmd_rename(&archive, &files, &opts),
        other => {
            eprintln!("error: unknown command '{other}'");
            usage();
            1
        }
    };
    std::process::exit(code);
}

/// Open an archive, reporting errors and problems with its list of files.
fn open(path: &Path, o: &Opts) -> Option<ArchiveInfo> {
    match engine::open(path, &read_ctx(o)) {
        Ok(info) => {
            for w in &info.warnings {
                eprintln!("warning: {w}");
            }
            Some(info)
        }
        Err(e) => {
            eprintln!("error: {e}");
            None
        }
    }
}

/// Report the files that failed. The exit code is 1 when there are any.
fn finish(stats: &Stats) -> i32 {
    for w in &stats.warnings {
        eprintln!("error: {w}");
    }
    i32::from(!stats.warnings.is_empty())
}

/// Entries named on the command line: exact names, folders with everything
/// in them, and `*` / `?` patterns.
fn matching(info: &ArchiveInfo, wanted: &[String]) -> HashSet<String> {
    let lower: Vec<String> = wanted
        .iter()
        .map(|w| w.trim_end_matches('/').to_lowercase())
        .collect();
    info.entries
        .iter()
        .filter(|e| {
            let name = e.name.trim_end_matches('/').to_lowercase();
            let base = name.rsplit('/').next().unwrap_or(&name);
            lower.iter().any(|w| {
                name == *w
                    || name.strip_prefix(w.as_str()).is_some_and(|r| r.starts_with('/'))
                    || (w.contains(['*', '?'])
                        && (engine::glob_match(w, &name) || engine::glob_match(w, base)))
            })
        })
        .map(|e| e.name.clone())
        .collect()
}

fn cmd_list(path: &Path, o: &Opts, verbose: bool) -> i32 {
    let Some(info) = open(path, o) else { return 1 };
    println!(
        "Archive: {}  [{}]",
        info.path.display(),
        info.format.display_name()
    );
    if let Some(c) = &info.comment {
        if !c.is_empty() {
            println!("Comment: {}", c.replace('\n', " "));
        }
    }
    println!();
    if verbose {
        println!(
            "{:>12} {:>12} {:<10} {:<19} {:<10} {}",
            "Size", "Compressed", "CRC", "Modified", "Method", "Name"
        );
    } else {
        println!("{:>12}  {}", "Size", "Name");
    }
    let mut total = 0u64;
    let mut packed = 0u64;
    for e in &info.entries {
        let size = if e.is_dir {
            String::new()
        } else {
            format_size(e.size)
        };
        if verbose {
            let comp = if e.is_dir {
                String::new()
            } else {
                format_size(e.packed)
            };
            println!(
                "{:>12} {:>12} {:<10} {:<19} {:<10} {}",
                size,
                comp,
                e.crc.map(|c| format!("{c:08X}")).unwrap_or_default(),
                e.modified
                    .map(|d| d.format("%Y-%m-%d %H:%M").to_string())
                    .unwrap_or_default(),
                e.method,
                e.name
            );
        } else {
            println!("{:>12}  {}", size, e.name);
        }
        if !e.is_dir {
            total += e.size;
            packed += e.packed;
        }
    }
    println!();
    println!(
        "{} file(s), {} folder(s) — {} in {}",
        info.entries.iter().filter(|e| !e.is_dir).count(),
        info.entries.iter().filter(|e| e.is_dir).count(),
        format_size(total),
        format_size(packed)
    );
    0
}

fn cmd_extract(archive: &Path, files: &[PathBuf], o: &Opts, flat: bool) -> i32 {
    let Some(info) = open(archive, o) else { return 1 };
    // Without -o: an existing folder on the command line is the target.
    let dest_arg = match &o.out_dir {
        Some(_) => PathBuf::new(),
        None => files.iter().find(|p| p.is_dir()).cloned().unwrap_or_default(),
    };
    let mut dest = o
        .out_dir
        .clone()
        .or_else(|| Some(dest_arg.clone()).filter(|p| !p.as_os_str().is_empty()))
        .unwrap_or_else(|| {
            archive
                .parent()
                .map(|p| p.to_path_buf())
                .unwrap_or_else(|| PathBuf::from("."))
        });
    match o.target.as_deref() {
        Some("name") => {
            dest = dest.join(superzip::app::single_stem(archive));
        }
        Some("auto") => {
            let roots: HashSet<&str> = info
                .entries
                .iter()
                .map(|e| e.name.split('/').next().unwrap_or(""))
                .collect();
            if roots.len() != 1 {
                dest = dest.join(superzip::app::single_stem(archive));
            }
        }
        _ => {}
    }
    let wanted: Vec<String> = files
        .iter()
        .filter(|p| **p != dest_arg)
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .collect();
    let names = matching(&info, &wanted);
    if names.is_empty() && !wanted.is_empty() {
        eprintln!("error: no matching files in the archive");
        return 1;
    }
    let plan = ExtractPlan {
        dest,
        all: wanted.is_empty(),
        names,
        overwrite: o.overwrite.unwrap_or(OverwritePolicy::Overwrite),
        flat: flat || o.flat,
        password: o.password.clone(),
        delete_after: false,
    };
    let (job, _progress) = job_for("Extracting");
    match engine::extract(&info, &plan, &job) {
        Ok(stats) => {
            println!("{}", stats.summary());
            finish(&stats)
        }
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

fn cmd_test(archive: &Path, o: &Opts) -> i32 {
    let Some(info) = open(archive, o) else { return 1 };
    let (job, _p) = job_for("Testing");
    match engine::test(&info, &job) {
        Ok(stats) => {
            if stats.warnings.is_empty() {
                println!("No errors found during test operation.");
            }
            finish(&stats)
        }
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

fn cmd_create(archive: &Path, files: &[PathBuf], o: &Opts, fresh: bool) -> i32 {
    if files.is_empty() {
        eprintln!("error: no files to archive");
        return 1;
    }
    if fresh && archive.exists() && !o.assume_yes {
        eprintln!(
            "error: {} already exists (use -y to overwrite)",
            archive.display()
        );
        return 1;
    }
    if !fresh && archive.exists() {
        return cmd_add_to_existing(archive, files, o);
    }
    let format = o.format.unwrap_or_else(|| Format::detect(archive));
    let exclude = superzip::settings::Settings::load().excluded_patterns();
    let inputs = match engine::build_inputs(files, &exclude) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("error: {e}");
            return 1;
        }
    };
    if inputs.is_empty() {
        eprintln!("error: no files to archive");
        return 1;
    }
    let method = match o.method.as_deref() {
        None => engine::Method::default_for(format),
        Some(id) => match engine::Method::from_id(id) {
            Some(m) if engine::Method::choices(format).contains(&m) => m,
            _ => {
                let offered: Vec<&str> =
                    engine::Method::choices(format).iter().map(|m| m.id()).collect();
                if offered.is_empty() {
                    eprintln!("error: {} archives have no method choice", format.display_name());
                } else {
                    eprintln!(
                        "error: unknown method '{id}' for {} (use {})",
                        format.display_name(),
                        offered.join(", ")
                    );
                }
                return 1;
            }
        },
    };
    let plan = CreatePlan {
        target: archive.to_path_buf(),
        format,
        level: o.level.unwrap_or(5),
        method,
        password: o.password.clone(),
        encryption: if o.password.is_some() {
            match format {
                Format::SevenZ => EncKind::SevenZAes,
                Format::ZipX => EncKind::Aes256,
                Format::Zip => EncKind::ZipCrypto,
                _ => EncKind::None,
            }
        } else {
            EncKind::None
        },
        encrypt_names: false,
        split: o.volume,
        comment: None,
        threads: 0,
        store_symlinks: true,
        sfx: o.sfx,
        sfx_meta: engine::SfxMeta::default(),
        test_after: true,
        delete_src: false,
        force_zip64: false,
        utf8_names: true,
    };

    let (job, _p) = job_for("Archiving");
    match engine::create(&plan, &inputs, &job) {
        Ok(stats) => {
            println!("{}", stats.summary());
            if let Some(split) = plan.split {
                println!("Split into volumes of {}", format_size(split));
            }
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

/// `sz a` on an archive that exists: add the files to it (a file with the
/// same name is replaced).
fn cmd_add_to_existing(archive: &Path, files: &[PathBuf], o: &Opts) -> i32 {
    let Some(info) = open(archive, o) else { return 1 };
    if !engine::can_modify(&info) {
        eprintln!(
            "error: {} archives cannot be modified (use c to create a new one)",
            info.format.display_name()
        );
        return 1;
    }
    let plan = CreatePlan {
        target: info.path.clone(),
        format: info.format,
        level: o.level.unwrap_or(5),
        password: o.password.clone(),
        encryption: match (&o.password, info.format) {
            (Some(_), Format::Zip) => EncKind::ZipCrypto,
            (Some(_), Format::ZipX) => EncKind::Aes256,
            (Some(_), Format::SevenZ) => EncKind::SevenZAes,
            _ => EncKind::None,
        },
        ..CreatePlan::default()
    };
    let (job, _p) = job_for("Adding files");
    match engine::add_files(&info, files, &plan, &job) {
        Ok(stats) => {
            println!("{}", stats.summary());
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

fn cmd_delete(archive: &Path, files: &[PathBuf], o: &Opts) -> i32 {
    if files.is_empty() {
        eprintln!("error: no files given");
        return 1;
    }
    let Some(info) = open(archive, o) else { return 1 };
    let names: Vec<String> = files
        .iter()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .collect();
    let (job, _p) = job_for("Deleting");
    match engine::delete_entries(&info, &names, &job) {
        Ok(stats) => {
            println!("{}", stats.summary());
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

fn cmd_rename(archive: &Path, files: &[PathBuf], o: &Opts) -> i32 {
    if files.len() != 2 {
        eprintln!("error: rn needs <old_name> <new_name>");
        return 1;
    }
    let Some(info) = open(archive, o) else { return 1 };
    let from = files[0].to_string_lossy().replace('\\', "/");
    let to = files[1].to_string_lossy().replace('\\', "/");
    let (job, _p) = job_for("Renaming");
    match engine::rename_entry(&info, &from, &to, &job) {
        Ok(_) => {
            println!("Renamed {from} -> {to}");
            0
        }
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}
