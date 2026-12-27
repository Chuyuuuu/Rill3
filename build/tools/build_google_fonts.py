#!/usr/bin/env python3
"""Generate harmonized, compact Google Fonts variable TTF assets for Rill GUI.

Sources (all SIL Open Font License v1.1 from github.com/google/fonts):
  - ofl/googlesans/GoogleSans[GRAD,opsz,wght].ttf
  - ofl/googlesanscode/GoogleSansCode[wght].ttf
  - ofl/notosanssc/NotoSansSC[wght].ttf

Supports both raw .ttf sources and already-instanced .ttf.gz sources in --src-dir.

Usage:
  python3 build/tools/build_google_fonts.py --src-dir <dir> --out-dir internal/gui/assets/fonts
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
    # Basic Latin, Latin-1 Supplement, General Punctuation, Currency, Arrows, Math
    ranges = [
        (0x0020, 0x0180),
        (0x2000, 0x2070),
        (0x20A0, 0x20D0),
        (0x2190, 0x2200),
        (0x2200, 0x2300),
    ]
    out = []
    for lo, hi in ranges:
        out.extend(range(lo, hi))
    return out


def build_cjk_unicodes(repo_root: str):
    chars = set()
    # 1. GB2312 Level-1 (3,755 most frequent Simplified Chinese characters — 99.9% of everyday Chinese)
    for b1 in range(0xB0, 0xD8):
        for b2 in range(0xA1, 0xFF):
            if b1 == 0xD7 and b2 > 0xF9:
                continue
            try:
                chars.add(ord(bytes([b1, b2]).decode("gb2312")))
            except Exception:
                pass

    # 2. CJK punctuation, Hiragana, Katakana, Fullwidth ASCII & punctuation
    chars |= set(range(0x3000, 0x3100))
    chars |= set(range(0xFF00, 0xFFF0))
    chars |= {0x2014, 0x2018, 0x2019, 0x201C, 0x201D, 0x2026, 0x00B7}

    # 3. Common HK/TW Traditional Chinese, modern names, and proxy/network/region terms
    extras = (
        "臺灣臺北高雄香港澳門廣東深圳廣州韓國首爾東京大阪新加坡馬來西亞泰國印度英國倫敦法國巴黎德國法蘭克福"
        "荷蘭阿姆斯特丹美國紐約洛杉磯聖荷西西雅圖加拿大溫哥華多倫多澳洲雪梨俄羅斯莫斯科"
        "節點連線連接斷開設定設置網路網絡代理伺服器服務器客戶端系統日誌錯誤警告成功失敗確認取消保存套用應用"
        "選擇導入匯入導出匯出刪除編輯分享測速延遲下載上傳速率流量統計圖表趨勢小時週月今日"
        "啟動關閉開機靜默伴侶模式配置檔案文件路徑複製貼上剪貼簿加密解密密鑰金鑰鹽值訂閱鏈接連結混淆協議棧"
        "軌道通道彈性直連中轉專線家寬原生解鎖倍率清單列表清空重置刷新檢查更新版本語言主題深色淺色"
        "浏览器打开下载跳过忽略稍后提醒校验签名"
        "啰呗喵哒囧鑫淼焱垚睿琪喆祎昇邨喺咗佢嘅啲冇靚嚟啱睇唔咁嗰嘢攞搵㗎咩甯"
        "玥瑄宸皓茗岚汐烨昊晟曦槿梓轩涵熙泽桐霖畅悦靓沪粤港台澳日韩新马泰印俄德法英美加"
    )
    chars |= {ord(c) for c in extras}

    # 4. All non-ASCII runes present anywhere in the Go codebase
    for pat in ("internal/gui/*.go", "internal/rill/*.go", "internal/update/*.go", "cmd/**/*.go"):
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
    chars |= {
        0x0020, 0x00A0, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004,
        0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200A, 0x200B, 0x202F, 0x205F,
    }
    # Drop obsolete vertical-kana & Suzhou tone marks with extreme vertical bounds
    chars -= {0x302A, 0x302B, 0x302C, 0x302D, 0x3031, 0x3032, 0xFFE8}
    return sorted(chars)


def open_font_any(src_dir: str, candidates):
    for name in candidates:
        p = os.path.join(src_dir, name)
        if not os.path.exists(p):
            continue
        if p.endswith(".gz"):
            raw = gzip.decompress(open(p, "rb").read())
            return TTFont(io.BytesIO(raw))
        return TTFont(p)
    raise FileNotFoundError(f"none of {candidates} found in {src_dir}")


def subset_and_instance(tt: TTFont, unicodes, axis_limits, drop_tables, features):
    opts = Options()
    opts.hinting = False
    opts.layout_features = features
    opts.drop_tables += drop_tables
    sub = Subsetter(options=opts)
    if unicodes is not None:
        sub.populate(unicodes=unicodes)
    else:
        sub.populate(unicodes=list(tt.getBestCmap().keys()))
    sub.subset(tt)
    buf = io.BytesIO()
    tt.save(buf)
    buf.seek(0)
    tt = TTFont(buf)
    if axis_limits and "fvar" in tt:
        present = {ax.axisTag for ax in tt["fvar"].axes}
        filtered = {k: v for k, v in axis_limits.items() if k in present}
        if filtered:
            instancer.instantiateVariableFont(tt, filtered, inplace=True)
    return tt


def write_gz(tt: TTFont, out_path: str):
    buf = io.BytesIO()
    tt.save(buf)
    raw = buf.getvalue()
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
    common_drop = ["fpgm", "prep", "cvt ", "gasp", "STAT", "BASE", "DSIG"]

    # 1. Google Sans (UI Sans-Serif: Latin, Punctuation, Currency, Arrows, Math)
    gs = open_font_any(args.src_dir, ["GoogleSans.ttf", "GoogleSans[GRAD,opsz,wght].ttf", "GoogleSans-VF.ttf.gz"])
    gs = subset_and_instance(
        gs,
        build_latin_unicodes(),
        {"GRAD": 0, "opsz": 18, "wght": (400, 600)},
        common_drop,
        ["kern", "liga", "clig", "calt", "ccmp", "tnum", "lnum", "locl", "case"],
    )
    write_gz(gs, os.path.join(args.out_dir, "GoogleSans-VF.ttf.gz"))

    # 2. Google Sans Code (Monospace: Addresses, Telemetry, Logs, JSON, YAML, URIs)
    gsc = open_font_any(args.src_dir, ["GoogleSansCode.ttf", "GoogleSansCode[wght].ttf", "GoogleSansCode-VF.ttf.gz"])
    gsc = subset_and_instance(
        gsc,
        None,
        {"wght": (400, 600)},
        common_drop,
        ["*"],
    )
    write_gz(gsc, os.path.join(args.out_dir, "GoogleSansCode-VF.ttf.gz"))

    # 3. Noto Sans SC (GB2312 Level-1 + common HK/TW Traditional + Kana + Punctuation + UI)
    # Harmonize vertical line metrics with Google Sans (966 / -286 / 0 @ 1000 upem)
    # and match ASCII space advance width (232) for symmetrical CJK<->Latin spacing.
    nsc = open_font_any(args.src_dir, ["NotoSansSC.ttf", "NotoSansSC[wght].ttf", "NotoSansSC-VF.ttf.gz"])
    nsc = subset_and_instance(
        nsc,
        build_cjk_unicodes(args.repo_root),
        {"wght": (400, 600)},
        common_drop + ["vhea", "vmtx", "VORG", "GDEF", "GPOS", "GSUB"],
        [],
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
    nsc_cmap = nsc.getBestCmap()
    for sp_cp in (0x0020, 0x00A0):
        sp_gn = nsc_cmap.get(sp_cp)
        if sp_gn and sp_gn in nsc["hmtx"].metrics:
            _, lsb = nsc["hmtx"][sp_gn]
            nsc["hmtx"][sp_gn] = (232, lsb)
    write_gz(nsc, os.path.join(args.out_dir, "NotoSansSC-VF.ttf.gz"))


if __name__ == "__main__":
    main()
