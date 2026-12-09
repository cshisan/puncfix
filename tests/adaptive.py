"""Offline PE layout regression. Requires Python pefile and the local baseline backup/PDB."""
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

import pefile

ROOT = Path(__file__).resolve().parents[1]
EXE = ROOT / "target/release/puncfix.exe"
SOURCE = ROOT / "release/puncfix-backup/InputService.original.dll"
PDB = Path(os.environ["TEMP"]) / "puncfix-diagnostics/InputService.pdb"


def run(*args, success=True):
    result = subprocess.run([str(EXE), *map(str, args)], capture_output=True, text=True)
    assert (result.returncode == 0) == success, (result.stdout, result.stderr)
    return result.stdout.strip()


def main():
    directory = Path(tempfile.mkdtemp(prefix="adaptive-test-", dir=ROOT / "target"))
    baseline = json.loads(run("analyze", SOURCE, PDB))
    image = pefile.PE(str(SOURCE))
    first_raw = min(section.PointerToRawData for section in image.sections if section.SizeOfRawData)
    gap = 0x1000
    for section in image.sections:
        if section.PointerToRawData >= first_raw:
            section.PointerToRawData += gap
    for debug in image.DIRECTORY_ENTRY_DEBUG:
        if debug.struct.PointerToRawData >= first_raw:
            debug.struct.PointerToRawData += gap
    certificate = image.OPTIONAL_HEADER.DATA_DIRECTORY[4]
    if certificate.VirtualAddress >= first_raw:
        certificate.VirtualAddress += gap
    if image.FILE_HEADER.PointerToSymbolTable >= first_raw:
        image.FILE_HEADER.PointerToSymbolTable += gap
    modified = image.write()
    shifted = modified[:first_raw] + bytes(gap) + modified[first_raw:]
    original = directory / "InputService.original.dll"
    original.write_bytes(shifted)
    manifest = json.loads(run("analyze", original, PDB))
    assert manifest["original_sha256"] != baseline["original_sha256"]
    assert manifest["rva"] == baseline["rva"]
    assert manifest["file_offset"] == baseline["file_offset"] + gap
    path = directory / "manifest.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    patched = directory / "InputService.patched.dll"
    run("prepare", original, path, patched)
    run("verify-pair", original, patched, path)
    run("load-check", patched, original, path)

    # A mismatched hash, arbitrary extra changes, and a mismatched CodeView age must fail.
    corrupt = bytearray(patched.read_bytes())
    corrupt[-1] ^= 1
    bad = directory / "bad.dll"
    bad.write_bytes(corrupt)
    run("verify-pair", original, bad, path, success=False)
    corrupt = bytearray(shifted)
    cv = corrupt.index(b"RSDS" + bytes.fromhex("ab9ce5df941ed0c373d1f8f897d15fee"))
    struct.pack_into("<I", corrupt, cv + 20, 0x7FFFFFFF)
    bad.write_bytes(corrupt)
    run("analyze", bad, PDB, success=False)
    # The caller must retain the original hash; prepare cannot write a different source.
    run("prepare", SOURCE, path, directory / "unexpected.dll", success=False)
    print("PASS: changed raw layout/hash, RVA-based load, wrong age/hash and extra-byte refusal.")
    print(directory)


if __name__ == "__main__":
    main()
