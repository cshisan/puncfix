#![cfg_attr(not(test), windows_subsystem = "windows")]

mod analysis;
mod gui;

use std::{
    ffi::c_void,
    fs::{self, OpenOptions},
    io::Write,
    os::windows::ffi::OsStrExt,
    path::Path,
    ptr,
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[link(name = "bcrypt")]
unsafe extern "system" {
    fn BCryptOpenAlgorithmProvider(
        algorithm: *mut *mut c_void,
        name: *const u16,
        implementation: *const u16,
        flags: u32,
    ) -> i32;
    fn BCryptHash(
        algorithm: *mut c_void,
        secret: *const u8,
        secret_len: u32,
        input: *const u8,
        input_len: u32,
        output: *mut u8,
        output_len: u32,
    ) -> i32;
    fn BCryptCloseAlgorithmProvider(algorithm: *mut c_void, flags: u32) -> i32;
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryExW(name: *const u16, file: *mut c_void, flags: u32) -> *mut c_void;
    fn FreeLibrary(module: *mut c_void) -> i32;
}

fn sha256(data: &[u8]) -> Result<String> {
    let len = u32::try_from(data.len())?;
    let name: Vec<u16> = "SHA256\0".encode_utf16().collect();
    let mut handle = ptr::null_mut();
    let mut digest = [0u8; 32];
    // All pointers remain valid for these synchronous BCrypt calls.
    unsafe {
        let status = BCryptOpenAlgorithmProvider(&mut handle, name.as_ptr(), ptr::null(), 0);
        if status < 0 {
            return Err(format!("BCryptOpenAlgorithmProvider: {status:#x}").into());
        }
        let status = BCryptHash(
            handle,
            ptr::null(),
            0,
            data.as_ptr(),
            len,
            digest.as_mut_ptr(),
            32,
        );
        let close_status = BCryptCloseAlgorithmProvider(handle, 0);
        if status < 0 || close_status < 0 {
            return Err(format!("BCryptHash/Close: {status:#x}/{close_status:#x}").into());
        }
    }
    Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn patch(data: &[u8], manifest: &analysis::Manifest) -> Result<Vec<u8>> {
    let mut patched = data.to_vec();
    let end = manifest
        .file_offset
        .checked_add(2)
        .ok_or("Invalid patch offset")?;
    patched
        .get_mut(manifest.file_offset..end)
        .ok_or("Patch outside file")?
        .copy_from_slice(&[0x90, 0x90]);
    analysis::verify_pair(data, &patched, manifest)?;
    Ok(patched)
}

fn read_manifest(path: &Path) -> Result<analysis::Manifest> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

fn write_new(path: &Path, data: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    let result = file.write_all(data).and_then(|()| file.sync_all());
    drop(file);
    if let Err(error) = result {
        let cleanup = fs::remove_file(path);
        return Err(format!("Write failed: {error}; partial-file cleanup: {cleanup:?}").into());
    }
    Ok(())
}

fn load_check(path: &Path, original: &Path, manifest: &analysis::Manifest) -> Result<()> {
    let data = fs::read(path)?;
    analysis::verify_pair(&fs::read(original)?, &data, manifest)?;
    let name: Vec<u16> = path
        .canonicalize()?
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect();
    // Restrict dependency lookup to the DLL directory and System32.
    let module = unsafe { LoadLibraryExW(name.as_ptr(), ptr::null_mut(), 0x1100) };
    if module.is_null() {
        return Err(std::io::Error::last_os_error().into());
    }
    // Memory uses an RVA; disk layout may differ between Windows builds.
    let matches = unsafe {
        std::slice::from_raw_parts(module.cast::<u8>().add(manifest.rva as usize), 2)
            == [0x90, 0x90]
    };
    if unsafe { FreeLibrary(module) } == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    if !matches {
        return Err("Loader returned a different module at the patch location.".into());
    }
    println!("LoadLibrary and mapped patch bytes verified.");
    Ok(())
}

fn run() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [] => gui::run()?,
        [command, source] if command == "symbol-info" => {
            println!("{}", serde_json::to_string(&analysis::symbol_info(&fs::read(source)?)?)?);
        }
        [command, source, pdb] if command == "analyze" => {
            println!("{}", serde_json::to_string(&analysis::analyze(&fs::read(source)?, Path::new(pdb))?)?);
        }
        [command, source] if command == "legacy-manifest" => {
            println!("{}", serde_json::to_string(&analysis::legacy_manifest(&fs::read(source)?)?)?);
        }
        [command, source, candidate] if command == "verify-legacy" => {
            let original = fs::read(source)?;
            analysis::verify_pair(&original, &fs::read(candidate)?, &analysis::legacy_manifest(&original)?)?;
        }
        [command, source, candidate, manifest] if command == "verify-pair" => {
            analysis::verify_pair(&fs::read(source)?, &fs::read(candidate)?, &read_manifest(Path::new(manifest))?)?;
        }
        [command, source, manifest, destination] if command == "prepare" => {
            let data = patch(&fs::read(source)?, &read_manifest(Path::new(manifest))?)?;
            write_new(Path::new(destination), &data)?;
            println!("Prepared patched DLL; SHA-256 {}", sha256(&data)?);
        }
        [command, source, original, manifest] if command == "load-check" => {
            load_check(Path::new(source), Path::new(original), &read_manifest(Path::new(manifest))?)?;
        }
        _ => return Err("Usage: puncfix symbol-info DLL | analyze DLL PDB | prepare ORIGINAL MANIFEST NEW_FILE | verify-pair ORIGINAL PATCHED MANIFEST | load-check PATCHED ORIGINAL MANIFEST | legacy-manifest ORIGINAL | verify-legacy ORIGINAL PATCHED".into()),
    }
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        if std::env::args_os().len() == 1 {
            gui::error(&error.to_string());
        } else {
            eprintln!("puncfix: {error}");
        }
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_match_standard_vectors() {
        assert_eq!(
            sha256(b"").unwrap(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256(b"abc").unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn does_not_overwrite_existing_output() {
        let directory = std::env::temp_dir().join(format!("puncfix-test-{}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        let path = directory.join("existing");
        fs::write(&path, b"keep").unwrap();
        assert!(write_new(&path, b"replace").is_err());
        assert_eq!(fs::read(&path).unwrap(), b"keep");
        fs::remove_file(path).unwrap();
        fs::remove_dir(directory).unwrap();
    }
}
