//! Developer helper: build a COFF short import library from a Windows PE DLL.
//! Used only on hosts that lack the MSVC SDK import libraries but do have
//! rust-lld.exe bundled with rustc. Zero dependencies; pure Rust.
//!
//! Usage: mkimplib <system-dll> <out.lib> [symbol ...]
//! With no symbol arguments, all named exports are included.

use std::env;
use std::fs;
use std::process::ExitCode;

fn u16le(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
fn u32le(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn rva_to_offset(b: &[u8], sections_off: usize, num_sections: usize, rva: u32) -> Option<usize> {
    for i in 0..num_sections {
        let s = sections_off + i * 40;
        let vsize = u32le(b, s + 8);
        let vaddr = u32le(b, s + 12);
        let raw_size = u32le(b, s + 16);
        let raw_ptr = u32le(b, s + 20);
        let span = vsize.max(raw_size);
        if rva >= vaddr && rva < vaddr.saturating_add(span) {
            return Some(raw_ptr as usize + (rva - vaddr) as usize);
        }
    }
    None
}

fn cstr(b: &[u8], off: usize) -> Option<String> {
    let tail = b.get(off..)?;
    let end = tail.iter().position(|&c| c == 0)?;
    String::from_utf8(tail[..end].to_vec()).ok()
}

fn exports(b: &[u8]) -> Result<Vec<(String, u16)>, String> {
    if b.len() < 0x40 || &b[0..2] != b"MZ" {
        return Err("not a PE file".into());
    }
    let pe = u32le(b, 0x3c) as usize;
    if b.get(pe..pe + 4) != Some(b"PE\0\0") {
        return Err("missing PE signature".into());
    }
    let coff = pe + 4;
    let num_sections = u16le(b, coff + 2) as usize;
    let size_opt = u16le(b, coff + 16) as usize;
    let opt = coff + 20;
    let magic = u16le(b, opt);
    let dd = match magic {
        0x20b => opt + 112,
        0x10b => opt + 96,
        _ => return Err(format!("unsupported PE magic {magic:#x}")),
    };
    let exp_rva = u32le(b, dd);
    if exp_rva == 0 {
        return Ok(Vec::new());
    }
    let sections = opt + size_opt;
    let exp_off = rva_to_offset(b, sections, num_sections, exp_rva)
        .ok_or_else(|| "export directory RVA not mapped".to_string())?;
    let num_names = u32le(b, exp_off + 24) as usize;
    let names_rva = u32le(b, exp_off + 32);
    let ords_rva = u32le(b, exp_off + 36);
    let names_off = rva_to_offset(b, sections, num_sections, names_rva)
        .ok_or_else(|| "export names RVA not mapped".to_string())?;
    let ords_off = rva_to_offset(b, sections, num_sections, ords_rva)
        .ok_or_else(|| "export ordinals RVA not mapped".to_string())?;

    let mut out = Vec::with_capacity(num_names);
    for i in 0..num_names {
        let name_ptr = u32::from_le_bytes([
            b[names_off + i * 4],
            b[names_off + i * 4 + 1],
            b[names_off + i * 4 + 2],
            b[names_off + i * 4 + 3],
        ]);
        let name_off = rva_to_offset(b, sections, num_sections, name_ptr)
            .ok_or_else(|| "export name RVA not mapped".to_string())?;
        let name = cstr(b, name_off).ok_or_else(|| "invalid export name".to_string())?;
        let ordinal = u16le(b, ords_off + i * 2);
        if name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_?@$.".contains(&c))
        {
            out.push((name, ordinal));
        }
    }
    Ok(out)
}

fn archive_member(name: &str, data: &[u8]) -> Vec<u8> {
    let mut m = Vec::new();
    let name_field = format!("{name:<16}");
    m.extend_from_slice(name_field.as_bytes());
    m.extend_from_slice(format!("{:<12}", "0").as_bytes());
    m.extend_from_slice(format!("{:<6}", "0").as_bytes());
    m.extend_from_slice(format!("{:<6}", "0").as_bytes());
    m.extend_from_slice(format!("{:<8}", "0").as_bytes());
    m.extend_from_slice(format!("{:<10}", data.len()).as_bytes());
    m.extend_from_slice(b"`\n");
    m.extend_from_slice(data);
    if data.len() % 2 == 1 {
        m.push(b'\n');
    }
    m
}

fn linker_member(offsets: &[u32], names: &[String]) -> Vec<u8> {
    let mut content = Vec::new();
    content.extend_from_slice(&(names.len() as u32).to_be_bytes());
    for &off in offsets {
        content.extend_from_slice(&off.to_be_bytes());
    }
    for n in names {
        content.extend_from_slice(n.as_bytes());
        content.push(0);
    }
    archive_member("/", &content)
}

fn short_import(name: &str, dll: &str, ordinal: u16) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&0u16.to_le_bytes()); // Sig1
    data.extend_from_slice(&0xffffu16.to_le_bytes()); // Sig2
    data.extend_from_slice(&0u16.to_le_bytes()); // Version
    data.extend_from_slice(&0x8664u16.to_le_bytes()); // Machine: AMD64
    data.extend_from_slice(&0u32.to_le_bytes()); // TimeDateStamp
    let strings = format!("{name}\0{dll}\0").into_bytes();
    data.extend_from_slice(&(strings.len() as u32).to_le_bytes()); // SizeOfData
    data.extend_from_slice(&ordinal.to_le_bytes()); // Ordinal/Hint
    data.extend_from_slice(&4u16.to_le_bytes()); // IMPORT_CODE | IMPORT_NAME
    data.extend_from_slice(&strings);
    data
}

fn build_lib(dll_path: &str, out_path: &str, filter: &[String]) -> Result<(), String> {
    let bytes = fs::read(dll_path).map_err(|e| format!("read {dll_path}: {e}"))?;
    let dll_name = std::path::Path::new(dll_path)
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| "invalid DLL name".to_string())?;
    let all = exports(&bytes)?;
    let chosen: Vec<(String, u16)> = if filter.is_empty() {
        all
    } else {
        all.into_iter()
            .filter(|(name, _)| filter.iter().any(|f| f == name))
            .collect()
    };

    // Placeholder offsets first; patch after member sizes are known.
    let mut archive = b"!<arch>\n".to_vec();
    let first_linker = archive.len();
    let link0 = linker_member(&[], &[]);
    let link1 = linker_member(&[], &[]);
    archive.extend_from_slice(&link0);
    let second_linker = archive.len();
    archive.extend_from_slice(&link1);

    let mut offsets = Vec::with_capacity(chosen.len());
    let mut names = Vec::with_capacity(chosen.len());
    for (name, ordinal) in &chosen {
        offsets.push(archive.len() as u32);
        names.push(name.clone());
        archive.extend_from_slice(&archive_member("imp", &short_import(name, dll_name, *ordinal)));
    }
    let patched0 = linker_member(&offsets, &names);
    let patched1 = patched0.clone();
    archive[first_linker..first_linker + patched0.len()].copy_from_slice(&patched0);
    archive[second_linker..second_linker + patched1.len()].copy_from_slice(&patched1);
    fs::write(out_path, &archive).map_err(|e| format!("write {out_path}: {e}"))?;
    println!("wrote {out_path} with {} imports from {dll_name}", chosen.len());
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        eprintln!("usage: mkimplib <system-dll> <out.lib> [symbol ...]");
        return ExitCode::FAILURE;
    }
    match build_lib(&args[1], &args[2], &args[3..]) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ERROR: {e}");
            ExitCode::FAILURE
        }
    }
}
