#!/usr/bin/env python3
"""Build a reproducible companion archive from tracked distribution notices."""
import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile
import zipfile


ROOT = Path(__file__).resolve().parents[1]
REQUIRED = {
    "LICENSE", "THIRD_PARTY_NOTICES.md", "third_party/go/README.md",
    "third_party/android/README.md", "third_party/assets/README.md",
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    # 从索引取文件名，避免混入构建日志和开发机上的临时文件。
    listing = subprocess.check_output(
        ["git", "ls-files", "-z", "--", "LICENSE", "THIRD_PARTY_NOTICES.md", "third_party"],
        cwd=ROOT,
    )
    names = sorted(os.fsdecode(s) for s in listing.split(b"\0") if s)
    missing = REQUIRED.difference(names)
    if missing:
        parser.error("missing tracked notices: " + ", ".join(sorted(missing)))
    # 用相同的清单核对独立压缩包与应用内的许可目录。
    disk = {
        p.relative_to(ROOT).as_posix()
        for p in (ROOT / "third_party").rglob("*")
        if p.name != ".DS_Store" and (p.is_file() or p.is_symlink())
    }
    if disk != {s for s in names if s.startswith("third_party/")}:
        parser.error("third_party files differ from the index")
    subprocess.run(
        ["git", "diff", "--quiet", "--", "LICENSE", "THIRD_PARTY_NOTICES.md", "third_party"],
        cwd=ROOT, check=True,
    )
    for page in (ROOT / n for n in names if n.endswith(".md")):
        for target in re.findall(r"\]\(([^ )]+)\)", page.read_text(encoding="utf-8")):
            if target.startswith(("https://", "http://", "mailto:", "#")):
                continue
            link = (page.parent / target.split("#")[0]).resolve()
            if ROOT not in link.parents or link.relative_to(ROOT).as_posix() not in names:
                parser.error(f"missing notice target: {target}")
    if args.output.suffix.lower() != ".zip" or args.output.exists():
        parser.error("supply a new .zip path")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.output.parent) as scratch:
        archive = Path(scratch) / "notices.zip"
        with zipfile.ZipFile(archive, "w") as out:
            for name in names:
                src = ROOT / name
                if src.is_symlink() or not src.is_file() or ROOT not in src.resolve().parents:
                    parser.error(f"unsafe or missing notice: {name}")
                data = src.read_bytes()
                if not data.strip():
                    parser.error(f"empty notice: {name}")
                info = zipfile.ZipInfo(name)
                info.create_system = 3
                info.external_attr = 0o100644 << 16
                out.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED)
        with zipfile.ZipFile(archive) as check:
            if check.namelist() != names or check.testzip() is not None:
                raise RuntimeError("notice archive verification failed")
        os.link(archive, args.output)
    print(f"{len(names)} notices in {args.output}")


if __name__ == "__main__":
    main()
