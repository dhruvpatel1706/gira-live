"""Check that regenerated result files are identical to the committed ones.

Used by `make reproduce` after regenerating every table and replaying every recorded run. Gzip files
are compared by their decompressed content, because the compressed bytes can differ between zlib
builds while the records inside are the same. Every other file is compared byte for byte.
"""

from __future__ import annotations

import gzip
import subprocess
import sys
from pathlib import Path


def _git(*args: str) -> bytes:
    return subprocess.run(["git", *args], check=True, capture_output=True).stdout


def _content(path: str, data: bytes) -> bytes:
    return gzip.decompress(data) if path.endswith(".gz") else data


def main(paths: list[str]) -> int:
    tracked = [p for p in _git("ls-files", "-z", "--", *paths).decode().split("\0") if p]
    if not tracked:
        print(f"no committed files under {paths}")
        return 1
    changed = []
    for path in tracked:
        current = Path(path)
        if not current.exists():
            changed.append(f"{path} (missing)")
        elif _content(path, current.read_bytes()) != _content(path, _git("show", f"HEAD:{path}")):
            changed.append(path)
    if changed:
        print("regenerated files differ from the committed ones:")
        print("\n".join(f"  {c}" for c in changed))
        return 1
    print(f"reproduce: all {len(tracked)} committed result files match (gzip files compared by content)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
