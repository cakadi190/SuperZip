//! Shared by the tests that need a RAR archive: nothing in the project can
//! write one, but without compression the format is simple.

pub type Files = Vec<(&'static str, Vec<u8>)>;

pub fn crc32(data: &[u8]) -> u32 {
    crc32fast::hash(data)
}

fn vint(mut v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let more = v >> 7 != 0;
        out.push((v & 0x7f) as u8 | if more { 0x80 } else { 0 });
        v >>= 7;
        if !more {
            return out;
        }
    }
}

/// RAR 5 without compression.
pub fn rar5(files: &Files) -> Vec<u8> {
    let block = |body: Vec<u8>| {
        let mut sized = vint(body.len() as u64);
        sized.extend(body);
        let mut b = crc32(&sized).to_le_bytes().to_vec();
        b.extend(sized);
        b
    };
    let mut out = b"Rar!\x1a\x07\x01\0".to_vec();
    out.extend(block(vec![1, 0, 0]));
    for (name, data) in files {
        let mut b = vec![2, 2];
        b.extend(vint(data.len() as u64)); // data size
        b.extend([0x06]); // has mtime and CRC
        b.extend(vint(data.len() as u64));
        b.extend(vint(0x20));
        b.extend(1_700_000_000u32.to_le_bytes());
        b.extend(crc32(data).to_le_bytes());
        b.extend([0, 0]); // stored, Windows
        b.extend(vint(name.len() as u64));
        b.extend(name.as_bytes());
        out.extend(block(b));
        out.extend(data);
    }
    out.extend(block(vec![5, 0, 0]));
    out
}
