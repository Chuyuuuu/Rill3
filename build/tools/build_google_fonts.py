#!/usr/bin/env python3
"""Generate harmonized, compressed Google Fonts variable TTF assets for Rill GUI.

Sources (all SIL Open Font License v1.1 from github.com/google/fonts):
  - ofl/googlesans/GoogleSans[GRAD,opsz,wght].ttf
  - ofl/googlesanscode/GoogleSansCode[wght].ttf
  - ofl/notosanssc/NotoSansSC[wght].ttf

Usage:
  python3 build/tools/build_google_fonts.py --src-dir <dir_with_raw_ttfs> --out-dir internal/gui/assets/fonts
"""

import argparse
import glob
import gzip
import io
import os
from fontTools.subset import Options, Subsetter
from fontTools.ttLib import TTFont
from fontTools.varLib import instancer


def build_latin_unicodes():
    # Basic Latin, Latin-1 Supplement, Latin Extended-A/B, Greek, Cyrillic,
    # General Punctuation, Currency, Letterlike, Arrows, Math, Box, Geometric
    ranges = [
        (0x0020, 0x0250),
        (0x0370, 0x0500),
        (0x2000, 0x2070),
        (0x20A0, 0x20D0),
        (0x2100, 0x2200),
        (0x2200, 0x2300),
        (0x2500, 0x2600),
    ]
    out = []
    for lo, hi in ranges:
        out.extend(range(lo, hi))
    return out


def build_cjk_unicodes(repo_root: str):
    chars = set()
    # 1. Complete GB2312 (Level 1 + Level 2 Simplified Chinese, Kana, symbols)
    for b1 in range(0xA1, 0xF8):
        for b2 in range(0xA1, 0xFF):
            try:
                ch = bytes([b1, b2]).decode("gb2312")
                if ord(ch) >= 0x80:
                    chars.add(ord(ch))
            except Exception:
                pass

    # 2. Big5 Level-1 Traditional Chinese (common HK/TW node names & UI terms)
    for b1 in range(0xA4, 0xC7):
        for b2 in list(range(0x40, 0x7F)) + list(range(0xA1, 0xFF)):
            try:
                ch = bytes([b1, b2]).decode("big5")
                if ord(ch) >= 0x4E00:
                    chars.add(ord(ch))
            except Exception:
                pass

    # 3. CJK punctuation, Hiragana, Katakana, Fullwidth ASCII & punctuation
    chars |= set(range(0x3000, 0x3100))
    chars |= set(range(0xFF00, 0xFFF0))
    chars |= {0x2014, 0x2018, 0x2019, 0x201C, 0x201D, 0x2026, 0x00B7}

    # 4. Extra modern Chinese, HK/TW, and common node/region characters
    extras = (
        "啰呗喵哒囧鑫淼焱垚睿琪喆祎昇邨喺咗佢嘅啲冇靚嚟啱睇唔咁嗰嘢攞搵㗎咩甯"
        "玥瑄宸皓茗岚汐烨昊晟曦槿梓轩涵熙泽桐霖畅悦靓沪粤港台澳日韩新马泰印俄德法英美加澳"
    )
    chars |= {ord(c) for c in extras}

    # 5. All non-ASCII runes present in the Go codebase
    for pat in ("internal/gui/*.go", "internal/rill/*.go", "cmd/**/*.go"):
        for path in glob.glob(os.path.join(repo_root, pat), recursive=True):
            try:
                txt = open(path, encoding="utf-8").read()
            except Exception:
                continue
            for ch in txt:
                if ord(ch) >= 0x80:
                    chars.add(ord(ch))

    # Drop Latin/Greek/Cyrillic so Google Sans / Google Sans Code render them exclusively,
    # while RETAINING ASCII/Unicode spaces (U+0020, U+00A0, etc.) because go-text's
    # ignoreFaceChange keeps whitespace attached to the preceding CJK font run.
    chars -= set(range(0x0000, 0x0500))
    chars |= {0x0020, 0x00A0, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200A, 0x200B, 0x202F, 0x205F}
    # Drop obsolete vertical-kana & Suzhou tone marks with extreme vertical bounds
    chars -= {0x302A, 0x302B, 0x302C, 0x302D, 0x3031, 0x3032, 0xFFE8}
    return sorted(chars)


def subset_and_instance(src_path, unicodes, axis_limits, drop_tables, features):
    tt = TTFont(src_path)
    if unicodes is not None:
        opts = Options()
        opts.layout_features = features
        opts.drop_tables += drop_tables
        sub = Subsetter(options=opts)
        sub.populate(unicodes=unicodes)
        sub.subset(tt)
        buf = io.BytesIO()
        tt.save(buf)
        buf.seek(0)
        tt = TTFont(buf)
    if axis_limits:
        instancer.instantiateVariableFont(tt, axis_limits, inplace=True)
    return tt


def write_gz(tt: TTFont, out_path: str):
    buf = io.BytesIO()
    tt.save(buf)
    raw = buf.getvalue()
    # Deterministic gzip header (mtime=0) for reproducible builds.
    gz_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=gz_buf, compresslevel=9, mtime=0) as gz:
        gz.write(raw)
    gz_bytes = gz_buf.getvalue()
    with open(out_path, "wb") as f:
        f.write(gz_bytes)
    print(
        f"wrote {out_path}: raw={len(raw)/1024:.1f} KiB, gz={len(gz_bytes)/1024:.1f} KiB, "
        f"glyphs={len(tt.getGlyphOrder())}, hhea=({tt['hhea'].ascent},{tt['hhea'].descent},{tt['hhea'].lineGap})"
    )


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--src-dir", required=True)
    ap.add_argument("--out-dir", default="internal/gui/assets/fonts")
    ap.add_argument("--repo-root", default=".")
    args = ap.parse_args()

    os.makedirs(args.out_dir, exist_ok=True)

    # 1. Google Sans (UI Sans-Serif: Latin, Greek, Cyrillic, Punctuation, UI Symbols)
    gs = subset_and_instance(
        os.path.join(args.src_dir, "GoogleSans.ttf"),
        build_latin_unicodes(),
        {"GRAD": 0, "opsz": 18, "wght": (400, 600)},
        ["DSIG"],
        ["kern", "liga", "clig", "calt", "ccmp", "tnum", "lnum", "locl", "case"],
    )
    write_gz(gs, os.path.join(args.out_dir, "GoogleSans-VF.ttf.gz"))

    # 2. Google Sans Code (Monospace: Addresses, Telemetry, Logs, JSON, YAML, URIs)
    gsc = subset_and_instance(
        os.path.join(args.src_dir, "GoogleSansCode.ttf"),
        None,
        {"wght": (400, 600)},
        ["DSIG"],
        ["*"],
    )
    write_gz(gsc, os.path.join(args.out_dir, "GoogleSansCode-VF.ttf.gz"))

    # 3. Noto Sans SC (Simplified + Traditional Chinese, Kana, CJK Punctuation)
    # Harmonize vertical line metrics with Google Sans (966 / -286 / 0 @ 1000 upem)
    # so mixed CJK + Latin lines center identically inside MD3 buttons, pills, and inputs.
    nsc = subset_and_instance(
        os.path.join(args.src_dir, "NotoSansSC.ttf"),
        build_cjk_unicodes(args.repo_root),
        {"wght": (400, 600)},
        ["vhea", "vmtx", "VORG", "DSIG"],
        ["ccmp", "locl", "kern"],
    )
    nsc["hhea"].ascent = 966
    nsc["hhea"].descent = -286
    nsc["hhea"].lineGap = 0
    os2 = nsc["OS/2"]
    os2.sTypoAscender = 966
    os2.sTypoDescender = -286
    os2.sTypoLineGap = 0
    os2.usWinAscent = 966
    os2.usWinDescent = 286
    os2.fsSelection |= 0x0080  # USE_TYPO_METRICS
    # Match ASCII space advance width (232 @ 1000 upem) with Google Sans so
    # CJK->Latin and Latin->CJK spaces are visually identical.
    nsc_cmap = nsc.getBestCmap()
    for sp_cp in (0x0020, 0x00A0):
        sp_gn = nsc_cmap.get(sp_cp)
        if sp_gn and sp_gn in nsc["hmtx"].metrics:
            _, lsb = nsc["hmtx"][sp_gn]
            nsc["hmtx"][sp_gn] = (232, lsb)
    write_gz(nsc, os.path.join(args.out_dir, "NotoSansSC-VF.ttf.gz"))


if __name__ == "__main__":
    main()
