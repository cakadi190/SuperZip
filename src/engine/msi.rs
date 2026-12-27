//! Windows Installer packages (`.msi`, `.msm`).
//!
//! A package is a small database plus cabinets. The files in the cabinets
//! are named by keys; the real names and folders are in the `File`,
//! `Component` and `Directory` tables, so entries are shown under the paths
//! they are installed to. Anything that isn't mapped by the tables (and
//! patches, which have none) is shown as raw streams.

use std::collections::HashMap;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

use super::cab::Cabinet;
use super::members::{clean_name, le16, le32, Visit};
use super::{ReadCtx, Result};
use crate::model::Entry;
use crate::SzError;

pub const OLE_MAGIC: &[u8] = &[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1];

/// Office documents use the same container: the root folder's class ID says
/// whether this is an installer (000C1084), patch (1086) or transform (1082).
pub fn is_installer(path: &Path) -> bool {
    let probe = || -> io::Result<bool> {
        let mut f = std::fs::File::open(path)?;
        let mut h = [0u8; 512];
        f.read_exact(&mut h)?;
        let shift = u32::from(le16(&h, 30));
        if !h.starts_with(OLE_MAGIC) || !(9..=12).contains(&shift) {
            return Ok(false);
        }
        let root = (u64::from(le32(&h, 48)) + 1) << shift;
        f.seek(SeekFrom::Start(root))?;
        let mut e = [0u8; 128];
        f.read_exact(&mut e)?;
        Ok(matches!(le32(&e, 80), 0x000c_1084 | 0x000c_1086 | 0x000c_1082))
    };
    probe().unwrap_or(false)
}

type Package = msi::Package<Box<dyn super::volreader::ReadSeek>>;

/// `short|long` names, with the source part after ':' dropped.
fn long_name(s: &str) -> &str {
    let target = s.split(':').next().unwrap_or(s);
    target.rsplit('|').next().unwrap_or(target)
}

/// All rows of a table as strings (numbers are written out).
fn rows(pkg: &mut Package, table: &str, columns: &[&str]) -> Vec<Vec<String>> {
    let known = pkg
        .get_table(table)
        .is_some_and(|t| columns.iter().all(|c| t.has_column(c)));
    if !known {
        return Vec::new();
    }
    let Ok(found) = pkg.select_rows(msi::Select::table(table)) else {
        return Vec::new();
    };
    found
        .map(|row| {
            columns
                .iter()
                .map(|c| match &row[*c] {
                    msi::Value::Str(s) => s.clone(),
                    msi::Value::Int(i) => i.to_string(),
                    _ => String::new(),
                })
                .collect()
        })
        .collect()
}

/// Full install path of every folder in the `Directory` table.
fn folders(pkg: &mut Package) -> HashMap<String, String> {
    let table: HashMap<String, (String, String)> =
        rows(pkg, "Directory", &["Directory", "Directory_Parent", "DefaultDir"])
            .into_iter()
            .map(|mut r| {
                let name = r.pop().unwrap_or_default();
                let parent = r.pop().unwrap_or_default();
                (r.pop().unwrap_or_default(), (parent, name))
            })
            .collect();
    table
        .keys()
        .map(|id| {
            let mut parts = Vec::new();
            let mut at = id.as_str();
            // The depth limit also stops a loop in a damaged table.
            for _ in 0..64 {
                let Some((parent, name)) = table.get(at) else { break };
                if parent.is_empty() || parent == at {
                    break; // TARGETDIR
                }
                match long_name(name) {
                    // "." means "same as the parent", except for system
                    // folders, whose place is only known by their property.
                    "." if at.ends_with("Folder") => parts.push(at.trim_end_matches("Folder")),
                    "." | "" => {}
                    n => parts.push(n),
                }
                at = parent;
            }
            parts.reverse();
            (id.clone(), parts.join("/"))
        })
        .collect()
}

pub(super) fn walk(path: &Path, ctx: &ReadCtx, visit: &mut Visit) -> Result<()> {
    let broken = |e: io::Error| SzError::Broken(format!("Cannot read the installer: {e}"));
    let mut pkg = msi::Package::open(super::open_source(path)?).map_err(broken)?;

    let folders = folders(&mut pkg);
    let components: HashMap<String, String> = rows(&mut pkg, "Component", &["Component", "Directory_"])
        .into_iter()
        .map(|mut r| {
            let dir = r.pop().unwrap_or_default();
            (r.pop().unwrap_or_default(), dir)
        })
        .collect();
    // Cabinet key -> install path. Two components may install the same path;
    // the key then keeps them apart.
    let mut paths: HashMap<String, String> = HashMap::new();
    let mut taken: HashMap<String, u32> = HashMap::new();
    for r in rows(&mut pkg, "File", &["File", "Component_", "FileName"]) {
        let name = long_name(&r[2]);
        let dir = components.get(&r[1]).and_then(|d| folders.get(d)).map_or("", |d| d.as_str());
        let mut full = clean_name(&format!("{dir}/{name}"));
        if full.is_empty() {
            full = r[0].clone();
        }
        let n = taken.entry(full.to_lowercase()).or_default();
        *n += 1;
        if *n > 1 {
            full = match full.rsplit_once('/') {
                Some((d, f)) => format!("{d}/{} ({f})", r[0]),
                None => format!("{} ({full})", r[0]),
            };
        }
        paths.insert(r[0].clone(), full);
    }

    let mut streams: Vec<String> = pkg.streams().collect();
    streams.sort();
    let external: Vec<String> = rows(&mut pkg, "Media", &["DiskId", "Cabinet"])
        .into_iter()
        .filter_map(|mut r| r.pop())
        .filter(|c| !c.is_empty() && !c.starts_with('#'))
        .collect();

    let mut go = true;
    let mut cabinets = 0;
    // Cabinets inside the package, then the ones shipped next to it.
    for name in &streams {
        let mut stream = pkg.read_stream(name).map_err(broken)?;
        let mut magic = [0u8; 4];
        let is_cab = stream.read_exact(&mut magic).is_ok() && &magic == b"MSCF";
        stream.seek(SeekFrom::Start(0)).map_err(broken)?;
        if is_cab {
            cabinets += 1;
            walk_cabinet(stream, &paths, ctx, visit, &mut go)?;
        }
        if !go {
            return Ok(());
        }
    }
    let dir = path.parent().unwrap_or(Path::new(""));
    let mut missing = Vec::new();
    for name in &external {
        // Only a plain file name: the table is not trusted with paths.
        let file = Path::new(name).file_name().map(|n| dir.join(n)).unwrap_or_default();
        match std::fs::File::open(&file) {
            Ok(f) => {
                cabinets += 1;
                walk_cabinet(f, &paths, ctx, visit, &mut go)?;
                if !go {
                    return Ok(());
                }
            }
            Err(_) => missing.push(name.clone()),
        }
    }
    // Icons, custom actions and the like; everything, for a patch.
    for name in &streams {
        let mut stream = pkg.read_stream(name).map_err(broken)?;
        let size = stream.seek(SeekFrom::End(0)).map_err(broken)?;
        stream.seek(SeekFrom::Start(0)).map_err(broken)?;
        let mut magic = [0u8; 4];
        let is_cab = stream.read_exact(&mut magic).is_ok() && &magic == b"MSCF";
        stream.seek(SeekFrom::Start(0)).map_err(broken)?;
        if is_cab {
            continue;
        }
        let mut e = Entry::new(0, format!("[Installer]/{}", clean_name(name)));
        e.size = size;
        e.packed = size;
        e.method = "Store".into();
        if !visit(e, &mut stream)? {
            return Ok(());
        }
    }
    if !missing.is_empty() && cabinets == 0 {
        return Err(SzError::Broken(format!(
            "the files of this installer are in {}, which must be in the same folder",
            missing.join(", ")
        )));
    }
    Ok(())
}

fn walk_cabinet<R: Read + Seek>(
    r: R,
    paths: &HashMap<String, String>,
    ctx: &ReadCtx,
    visit: &mut Visit,
    go: &mut bool,
) -> Result<()> {
    let cabinet = Cabinet::open(r, ctx)
        .map_err(|e| SzError::Broken(format!("Cannot read a cabinet in the installer: {e}")))?;
    cabinet.walk(&mut |f, method, reader| {
        let name = paths.get(&f.name).cloned().unwrap_or_else(|| clean_name(&f.name));
        let mut e = Entry::new(0, name);
        e.size = f.size;
        e.method = method.into();
        e.modified = f.modified;
        e.attributes = Some(f.attributes).filter(|&a| a != 0);
        *go = visit(e, reader)?;
        Ok(*go)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(long_name("README~1.TXT|Read me first.txt"), "Read me first.txt");
        assert_eq!(long_name("app"), "app");
        assert_eq!(long_name("PROGRA~1|Program Files:Source"), "Program Files");
        assert_eq!(long_name(".:SRC"), ".");
    }
}
