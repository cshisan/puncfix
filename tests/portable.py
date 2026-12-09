"""Check release imports without installing/removing any system runtime libraries."""
from pathlib import Path
import pefile


def check(path):
    image = pefile.PE(str(path))
    assert image.FILE_HEADER.Machine == 0x8664, "Expected x64"
    assert image.OPTIONAL_HEADER.Subsystem == 2, "Expected Windows GUI subsystem"
    imports = {
        entry.dll.decode("ascii").lower()
        for table in ("DIRECTORY_ENTRY_IMPORT", "DIRECTORY_ENTRY_DELAY_IMPORT")
        for entry in getattr(image, table, [])
    }
    external_runtime = {
        name for name in imports
        if name.startswith(("vcruntime", "msvcp", "msvcr", "api-ms-win-crt-", "ucrtbase"))
    }
    assert not external_runtime, f"External CRT dependencies: {external_runtime}"
    print(f"PASS: {path.name}: x64 GUI, no external CRT imports")
    print("Imports:", ", ".join(sorted(imports)))


if __name__ == "__main__":
    check(Path(__file__).resolve().parents[1] / "target/release/puncfix.exe")
