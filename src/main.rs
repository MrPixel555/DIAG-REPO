#![cfg_attr(all(windows, not(test)), windows_subsystem = "windows")]

use std::env;
use std::fmt::Write as FmtWrite;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

const MSF7_MAGIC: &[u8; 32] = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0";
const MAX_DIRECTORY_BYTES: usize = 256 * 1024 * 1024;
const MAX_STREAMS: usize = 1_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
struct CodeViewInfo {
    pdb_name: String,
    guid: String,
    age: u32,
    machine: u16,
    bits: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PdbInfo {
    version: u32,
    signature: u32,
    age: u32,
    guid: String,
}

fn u16_at(data: &[u8], offset: usize) -> Result<u16, String> {
    let bytes = data
        .get(offset..offset.checked_add(2).ok_or("offset overflow")?)
        .ok_or_else(|| format!("truncated data at offset 0x{offset:X}"))?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn u32_at(data: &[u8], offset: usize) -> Result<u32, String> {
    let bytes = data
        .get(offset..offset.checked_add(4).ok_or("offset overflow")?)
        .ok_or_else(|| format!("truncated data at offset 0x{offset:X}"))?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn checked_range(data: &[u8], offset: usize, len: usize) -> Result<&[u8], String> {
    let end = offset.checked_add(len).ok_or("range overflow")?;
    data.get(offset..end)
        .ok_or_else(|| format!("range 0x{offset:X}..0x{end:X} exceeds file size"))
}

fn format_guid(raw: &[u8]) -> Result<String, String> {
    if raw.len() < 16 {
        return Err("GUID is shorter than 16 bytes".into());
    }
    let d1 = u32::from_le_bytes(raw[0..4].try_into().map_err(|_| "bad GUID field")?);
    let d2 = u16::from_le_bytes(raw[4..6].try_into().map_err(|_| "bad GUID field")?);
    let d3 = u16::from_le_bytes(raw[6..8].try_into().map_err(|_| "bad GUID field")?);
    Ok(format!(
        "{d1:08X}-{d2:04X}-{d3:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15]
    ))
}

fn rva_to_file_offset(
    rva: u32,
    sections: &[(u32, u32, u32, u32)],
) -> Option<usize> {
    sections.iter().find_map(|(virtual_address, virtual_size, raw_offset, raw_size)| {
        let delta = rva.checked_sub(*virtual_address)?;
        if delta < *raw_size && delta < (*virtual_size).max(*raw_size) {
            Some((*raw_offset as usize).checked_add(delta as usize)?)
        } else {
            None
        }
    })
}

fn parse_pe_codeview(bytes: &[u8]) -> Result<CodeViewInfo, String> {
    if checked_range(bytes, 0, 2)? != b"MZ" {
        return Err("input is not an MZ/PE image".into());
    }
    let pe_offset = u32_at(bytes, 0x3C)? as usize;
    if checked_range(bytes, pe_offset, 4)? != b"PE\0\0" {
        return Err("PE signature is missing".into());
    }

    let coff = pe_offset.checked_add(4).ok_or("PE offset overflow")?;
    let machine = u16_at(bytes, coff)?;
    let section_count = u16_at(bytes, coff + 2)? as usize;
    let optional_size = u16_at(bytes, coff + 16)? as usize;
    let optional = coff.checked_add(20).ok_or("COFF offset overflow")?;
    let magic = u16_at(bytes, optional)?;

    let (bits, number_of_directories_offset, directories_offset) = match magic {
        0x20B => (64, 108usize, 112usize),
        0x10B => (32, 92usize, 96usize),
        other => return Err(format!("unsupported OptionalHeader magic 0x{other:X}")),
    };

    let directory_count = u32_at(bytes, optional + number_of_directories_offset)?;
    if directory_count <= 6 {
        return Err("PE image has no debug data directory".into());
    }
    let debug_directory = optional
        .checked_add(directories_offset)
        .and_then(|v| v.checked_add(6 * 8))
        .ok_or("debug directory offset overflow")?;
    let debug_rva = u32_at(bytes, debug_directory)?;
    let debug_size = u32_at(bytes, debug_directory + 4)? as usize;
    if debug_rva == 0 || debug_size < 28 {
        return Err("PE debug directory is absent or empty".into());
    }
    if debug_size > 16 * 1024 * 1024 {
        return Err("PE debug directory exceeds the safety limit".into());
    }

    let section_table = optional
        .checked_add(optional_size)
        .ok_or("section table offset overflow")?;
    let mut sections = Vec::with_capacity(section_count);
    for index in 0..section_count {
        let entry = section_table
            .checked_add(index.checked_mul(40).ok_or("section index overflow")?)
            .ok_or("section offset overflow")?;
        checked_range(bytes, entry, 40)?;
        let virtual_size = u32_at(bytes, entry + 8)?;
        let virtual_address = u32_at(bytes, entry + 12)?;
        let raw_size = u32_at(bytes, entry + 16)?;
        let raw_offset = u32_at(bytes, entry + 20)?;
        sections.push((virtual_address, virtual_size, raw_offset, raw_size));
    }

    let debug_offset = rva_to_file_offset(debug_rva, &sections)
        .ok_or("debug directory RVA does not map to file data")?;
    let count = debug_size / 28;
    let mut found: Option<CodeViewInfo> = None;

    for index in 0..count {
        let entry = debug_offset
            .checked_add(index.checked_mul(28).ok_or("debug entry overflow")?)
            .ok_or("debug entry offset overflow")?;
        checked_range(bytes, entry, 28)?;
        let kind = u32_at(bytes, entry + 12)?;
        if kind != 2 {
            continue;
        }
        let data_size = u32_at(bytes, entry + 16)? as usize;
        let data_rva = u32_at(bytes, entry + 20)?;
        let data_pointer = u32_at(bytes, entry + 24)? as usize;
        if data_size < 24 || data_size > 1024 * 1024 {
            continue;
        }

        let data_offset = if data_pointer != 0
            && data_pointer
                .checked_add(data_size)
                .is_some_and(|end| end <= bytes.len())
        {
            data_pointer
        } else if let Some(offset) = rva_to_file_offset(data_rva, &sections) {
            offset
        } else {
            continue;
        };
        let cv = checked_range(bytes, data_offset, data_size)?;
        if cv.get(0..4) != Some(b"RSDS") {
            continue;
        }
        let guid = format_guid(checked_range(cv, 4, 16)?)?;
        let age = u32_at(cv, 20)?;
        let name_bytes = cv.get(24..).unwrap_or_default();
        let name_end = name_bytes.iter().position(|byte| *byte == 0).unwrap_or(name_bytes.len());
        let pdb_name = String::from_utf8_lossy(&name_bytes[..name_end]).trim().to_string();
        if pdb_name.is_empty() {
            return Err("RSDS record contains an empty PDB path".into());
        }
        let current = CodeViewInfo { pdb_name, guid, age, machine, bits };
        if found.is_some() {
            return Err("multiple RSDS CodeView records found; refusing ambiguous identity".into());
        }
        found = Some(current);
    }

    found.ok_or_else(|| "no RSDS CodeView record found in PE debug directory".into())
}

fn parse_pdb_msf(bytes: &[u8]) -> Result<PdbInfo, String> {
    if bytes.len() < 56 || checked_range(bytes, 0, 32)? != MSF7_MAGIC {
        return Err("input is not an MSF 7.00 PDB".into());
    }

    let block_size = u32_at(bytes, 32)? as usize;
    let number_of_blocks = u32_at(bytes, 40)? as usize;
    let directory_bytes = u32_at(bytes, 44)? as usize;
    let block_map_address = u32_at(bytes, 52)? as usize;

    if !(512..=65536).contains(&block_size) || !block_size.is_power_of_two() {
        return Err(format!("invalid MSF block size: {block_size}"));
    }
    let declared_file_size = number_of_blocks
        .checked_mul(block_size)
        .ok_or("MSF file size overflow")?;
    if number_of_blocks == 0 || declared_file_size > bytes.len() {
        return Err("MSF block count exceeds the PDB file size".into());
    }
    if directory_bytes == 0 || directory_bytes > MAX_DIRECTORY_BYTES {
        return Err("MSF stream directory size is invalid".into());
    }

    let directory_block_count = directory_bytes.div_ceil(block_size);
    let block_map_offset = block_map_address
        .checked_mul(block_size)
        .ok_or("MSF block-map offset overflow")?;
    let block_map_len = directory_block_count
        .checked_mul(4)
        .ok_or("MSF block-map length overflow")?;
    let block_map = checked_range(bytes, block_map_offset, block_map_len)?;

    let mut directory = Vec::with_capacity(directory_block_count * block_size);
    for index in 0..directory_block_count {
        let block = u32_at(block_map, index * 4)? as usize;
        if block >= number_of_blocks {
            return Err("MSF directory references an out-of-range block".into());
        }
        directory.extend_from_slice(checked_range(bytes, block * block_size, block_size)?);
    }
    directory.truncate(directory_bytes);

    let stream_count = u32_at(&directory, 0)? as usize;
    if stream_count < 2 || stream_count > MAX_STREAMS {
        return Err(format!("invalid PDB stream count: {stream_count}"));
    }
    let sizes_bytes = stream_count.checked_mul(4).ok_or("stream-size table overflow")?;
    checked_range(&directory, 4, sizes_bytes)?;

    let mut cursor = 4 + sizes_bytes;
    let mut pdb_stream_blocks: Option<Vec<usize>> = None;
    let mut pdb_stream_size = 0usize;

    for stream_index in 0..stream_count {
        let stream_size = u32_at(&directory, 4 + stream_index * 4)?;
        if stream_size == u32::MAX {
            continue;
        }
        let size = stream_size as usize;
        let block_count = size.div_ceil(block_size);
        let block_bytes = block_count.checked_mul(4).ok_or("stream block list overflow")?;
        let list = checked_range(&directory, cursor, block_bytes)?;
        if stream_index == 1 {
            let mut blocks = Vec::with_capacity(block_count);
            for index in 0..block_count {
                let block = u32_at(list, index * 4)? as usize;
                if block >= number_of_blocks {
                    return Err("PDB info stream references an out-of-range block".into());
                }
                blocks.push(block);
            }
            pdb_stream_blocks = Some(blocks);
            pdb_stream_size = size;
        }
        cursor = cursor.checked_add(block_bytes).ok_or("directory cursor overflow")?;
    }

    let blocks = pdb_stream_blocks.ok_or("PDB info stream (stream 1) is absent")?;
    if pdb_stream_size < 28 {
        return Err("PDB info stream is shorter than 28 bytes".into());
    }
    let mut stream = Vec::with_capacity(blocks.len() * block_size);
    for block in blocks {
        stream.extend_from_slice(checked_range(bytes, block * block_size, block_size)?);
    }
    stream.truncate(pdb_stream_size);

    let version = u32_at(&stream, 0)?;
    let signature = u32_at(&stream, 4)?;
    let age = u32_at(&stream, 8)?;
    let guid = format_guid(checked_range(&stream, 12, 16)?)?;

    Ok(PdbInfo { version, signature, age, guid })
}

fn basename_windows(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

fn default_dll_path() -> Result<PathBuf, String> {
    let windir = env::var_os("WINDIR").ok_or("WINDIR environment variable is unavailable")?;
    Ok(PathBuf::from(windir).join("System32").join("termsrv.dll"))
}

fn default_pdb_path(pdb_name: &str) -> Result<PathBuf, String> {
    let program_data = env::var_os("PROGRAMDATA").ok_or("PROGRAMDATA environment variable is unavailable")?;
    Ok(PathBuf::from(program_data).join("rdpmulti").join("sym").join(pdb_name))
}

fn default_report_path() -> PathBuf {
    let base = env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(env::temp_dir);
    base.join("rdpmulti-diagnostics").join("report.txt")
}

fn inspect(dll_path: &Path, pdb_override: Option<&Path>) -> (String, bool) {
    let mut report = String::new();
    let _ = writeln!(report, "rdpmulti read-only diagnostics");
    let _ = writeln!(report, "No Windows system settings or protected system files are modified; only this report is written.");
    let _ = writeln!(report, "DLL: {}", dll_path.display());

    let dll_bytes = match fs::read(dll_path) {
        Ok(bytes) => bytes,
        Err(error) => {
            let _ = writeln!(report, "ERROR: cannot read DLL: {error}");
            return (report, false);
        }
    };
    let codeview = match parse_pe_codeview(&dll_bytes) {
        Ok(info) => info,
        Err(error) => {
            let _ = writeln!(report, "ERROR: PE/RSDS parse failed: {error}");
            return (report, false);
        }
    };

    let architecture = match (codeview.machine, codeview.bits) {
        (0x8664, 64) => "x64",
        (0x014c, 32) => "x86",
        (0xAA64, 64) => "ARM64",
        _ => "unknown",
    };
    let _ = writeln!(report, "Architecture: {architecture} (machine 0x{:04X})", codeview.machine);
    let _ = writeln!(report, "RSDS PDB name: {}", codeview.pdb_name);
    let _ = writeln!(report, "RSDS GUID: {}", codeview.guid);
    let _ = writeln!(report, "RSDS Age: {}", codeview.age);

    let pdb_path = match pdb_override {
        Some(path) => path.to_path_buf(),
        None => match default_pdb_path(basename_windows(&codeview.pdb_name)) {
            Ok(path) => path,
            Err(error) => {
                let _ = writeln!(report, "ERROR: cannot determine default PDB path: {error}");
                return (report, false);
            }
        },
    };
    let _ = writeln!(report, "PDB: {}", pdb_path.display());

    let pdb_bytes = match fs::read(&pdb_path) {
        Ok(bytes) => bytes,
        Err(error) => {
            let _ = writeln!(report, "ERROR: cannot read PDB: {error}");
            return (report, false);
        }
    };
    let pdb = match parse_pdb_msf(&pdb_bytes) {
        Ok(info) => info,
        Err(error) => {
            let _ = writeln!(report, "ERROR: PDB/MSF parse failed: {error}");
            return (report, false);
        }
    };

    let filename_matches = Path::new(&pdb_path)
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case(basename_windows(&codeview.pdb_name)));
    let guid_matches = pdb.guid.eq_ignore_ascii_case(&codeview.guid);
    let age_matches = pdb.age == codeview.age;
    let _ = writeln!(report, "PDB Version: {}", pdb.version);
    let _ = writeln!(report, "PDB Signature: {}", pdb.signature);
    let _ = writeln!(report, "PDB GUID: {}", pdb.guid);
    let _ = writeln!(report, "PDB Age: {}", pdb.age);
    let _ = writeln!(report, "Filename match: {}", filename_matches);
    let _ = writeln!(report, "GUID match: {}", guid_matches);
    let _ = writeln!(report, "Age match: {}", age_matches);

    let matches = filename_matches && guid_matches && age_matches;
    if matches {
        let _ = writeln!(report, "RESULT: MATCH");
        let _ = writeln!(report, "The PDB identity matches the PE RSDS record.");
    } else {
        let _ = writeln!(report, "RESULT: MISMATCH");
        let _ = writeln!(report, "Do not use this PDB for symbol analysis of this DLL.");
    }
    (report, matches)
}

fn write_report(report: &str, path: &Path) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|error| format!("cannot create report directory: {error}"))?;
    fs::write(path, report).map_err(|error| format!("cannot write report: {error}"))
}

#[cfg(windows)]
fn notify(title: &str, message: &str, success: bool) {
    use std::ffi::c_void;
    #[link(name = "user32")]
    unsafe extern "system" {
        fn MessageBoxW(hwnd: *mut c_void, text: *const u16, caption: *const u16, kind: u32) -> i32;
    }
    let text: Vec<u16> = message.encode_utf16().chain(std::iter::once(0)).collect();
    let caption: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    let flags: u32 = if success { 0x0000_0040 } else { 0x0000_0010 };
    unsafe {
        let _ = MessageBoxW(std::ptr::null_mut(), text.as_ptr(), caption.as_ptr(), flags);
    }
}

#[cfg(not(windows))]
fn notify(_title: &str, message: &str, _success: bool) {
    eprintln!("{message}");
}

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let dll_path = match args.next() {
        Some(path) => PathBuf::from(path),
        None => match default_dll_path() {
            Ok(path) => path,
            Err(error) => {
                notify("rdpmulti diagnostics", &error, false);
                return ExitCode::from(2);
            }
        },
    };
    let pdb_path = args.next().map(PathBuf::from);
    let report_path = args.next().map(PathBuf::from).unwrap_or_else(default_report_path);

    let (report, matched) = inspect(&dll_path, pdb_path.as_deref());
    let report_saved = match write_report(&report, &report_path) {
        Ok(()) => true,
        Err(_) => false,
    };

    let status = if matched { "MATCH" } else { "MISMATCH / ERROR" };
    let report_status = if report_saved {
        format!("Report: {}", report_path.display())
    } else {
        "The report could not be saved; check the selected output directory permissions.".to_string()
    };
    let message = format!(
        "Diagnostics finished: {status}.\n\n{report_status}\n\nNo Windows system settings or protected system files were changed; only the diagnostic report was written.",
    );
    notify("rdpmulti diagnostics", &message, matched && report_saved);

    if matched && report_saved {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_guid_using_windows_byte_order() {
        let raw = [
            0xF9, 0x72, 0x6A, 0x3F, 0xC1, 0x86, 0xC4, 0xBD,
            0xCF, 0x4D, 0x8D, 0xBF, 0x83, 0x4F, 0xDA, 0xBD,
        ];
        assert_eq!(
            format_guid(&raw).unwrap(),
            "3F6A72F9-86C1-BDC4-CF4D-8DBF834FDABD"
        );
    }

    #[test]
    fn rejects_non_pe_input() {
        assert!(parse_pe_codeview(b"not a PE file").is_err());
    }

    #[test]
    fn rejects_non_msf_input() {
        assert!(parse_pdb_msf(b"not a PDB file").is_err());
    }

    #[test]
    fn parses_msf_pdb_info_stream_without_build_specific_values() {
        const BLOCK: usize = 512;
        let mut bytes = vec![0u8; BLOCK * 5];
        bytes[..32].copy_from_slice(MSF7_MAGIC);
        bytes[32..36].copy_from_slice(&(BLOCK as u32).to_le_bytes());
        bytes[36..40].copy_from_slice(&1u32.to_le_bytes());
        bytes[40..44].copy_from_slice(&5u32.to_le_bytes());
        let directory = [
            2u32, 4u32, 28u32, 3u32, 4u32,
        ];
        let mut dir_bytes = Vec::new();
        for value in directory {
            dir_bytes.extend_from_slice(&value.to_le_bytes());
        }
        bytes[44..48].copy_from_slice(&(dir_bytes.len() as u32).to_le_bytes());
        bytes[48..52].copy_from_slice(&0u32.to_le_bytes());
        bytes[52..56].copy_from_slice(&2u32.to_le_bytes());
        bytes[BLOCK..BLOCK + dir_bytes.len()].copy_from_slice(&dir_bytes);
        bytes[BLOCK * 2..BLOCK * 2 + 4].copy_from_slice(&1u32.to_le_bytes());

        let info = BLOCK * 4;
        bytes[info..info + 4].copy_from_slice(&20000404u32.to_le_bytes());
        bytes[info + 4..info + 8].copy_from_slice(&123u32.to_le_bytes());
        bytes[info + 8..info + 12].copy_from_slice(&2u32.to_le_bytes());
        bytes[info + 12..info + 28].copy_from_slice(&[
            0xF9, 0x72, 0x6A, 0x3F, 0xC1, 0x86, 0xC4, 0xBD,
            0xCF, 0x4D, 0x8D, 0xBF, 0x83, 0x4F, 0xDA, 0xBD,
        ]);

        let parsed = parse_pdb_msf(&bytes).unwrap();
        assert_eq!(parsed.age, 2);
        assert_eq!(parsed.guid, "3F6A72F9-86C1-BDC4-CF4D-8DBF834FDABD");
    }

    #[test]
    fn extracts_windows_path_basename() {
        assert_eq!(basename_windows(r"C:\symbols\termsrv.pdb"), "termsrv.pdb");
        assert_eq!(basename_windows("symbols/termsrv.pdb"), "termsrv.pdb");
    }
}
