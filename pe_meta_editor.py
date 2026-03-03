#!/usr/bin/env python3
"""
pe_meta_editor.py  —  Edit PE version metadata from a YAML config file.

Equivalent to what Resource Hacker does via its GUI:
  • Replaces / creates the RT_VERSION (type 16) resource.
  • Embeds .ico files as RT_ICON + RT_GROUP_ICON resources.
  • Optionally embeds a binary file as an RCDATA resource to boost PE entropy.

Usage
-----
    python pe_meta_editor.py <input.exe> <config.yaml>
    python pe_meta_editor.py <input.exe> <config.yaml> --verbose

Requirements
------------
    pip install pyyaml pywin32

Only works on Windows (uses win32api for resource updating).
"""

import sys
import os
import struct
import shutil
import argparse
from pathlib import Path
from typing import Optional

try:
    import yaml
except ImportError:
    sys.exit("[!] PyYAML not found — run: pip install pyyaml")

try:
    import win32api
except ImportError:
    sys.exit("[!] pywin32 not found — run: pip install pywin32")


# ── Windows resource type constants ───────────────────────────────────────────
RT_ICON        = 3    # Individual icon image
RT_GROUP_ICON  = 14   # Icon directory (groups RT_ICON entries)
RT_VERSION     = 16   # Version information
RT_RCDATA      = 10   # Raw / application-defined data


# ══════════════════════════════════════════════════════════════════════════════
#  Low-level binary helpers for VS_VERSION_INFO structures
#  Reference: https://learn.microsoft.com/en-us/windows/win32/menurc/vs-versioninfo
# ══════════════════════════════════════════════════════════════════════════════

def _a4(n: int) -> int:
    """Round n up to the next 4-byte boundary."""
    return (n + 3) & ~3


def _wz(s: str) -> bytes:
    """Encode a string as null-terminated UTF-16-LE (WCHAR[])."""
    return (s + "\x00").encode("utf-16-le")


def _node(key: str, children: bytes, wtype: int = 1) -> bytes:
    """
    Build a VERSION resource *container* node (wValueLength = 0).

        WORD  wLength       ← total size (4-byte aligned)
        WORD  wValueLength  ← 0
        WORD  wType         ← 1 (text)
        WCHAR szKey[]       ← null-terminated; padded to 4-byte align
        BYTE  Children[]    ← child structures; padded to 4-byte align
    """
    k  = _wz(key)
    hk = 6 + len(k)
    p1 = _a4(hk) - hk
    tb = hk + p1 + len(children)
    t  = _a4(tb)
    return struct.pack("<HHH", t, 0, wtype) + k + bytes(p1) + children + bytes(t - tb)


def _string(key: str, value: str) -> bytes:
    """
    Build a String *leaf* node (wType = 1, text).

        WORD  wLength       ← total size (4-byte aligned)
        WORD  wValueLength  ← character count of Value incl. null terminator
        WORD  wType         ← 1
        WCHAR szKey[]       ← null-terminated; padded
        WCHAR Value[]       ← null-terminated string; padded
    """
    k  = _wz(key)
    v  = _wz(value)
    hk = 6 + len(k)
    p1 = _a4(hk) - hk
    tb = hk + p1 + len(v)
    t  = _a4(tb)
    return struct.pack("<HHH", t, len(value) + 1, 1) + k + bytes(p1) + v + bytes(t - tb)


def _var_translation(lang_id: int, codepage: int) -> bytes:
    """
    Build the Translation Var *leaf* node (wType = 0, binary).

        WORD  wLength       ← total size (4-byte aligned)
        WORD  wValueLength  ← byte length of Value
        WORD  wType         ← 0 (binary)
        WCHAR szKey[]       ← "Translation"; padded
        WORD  Value[]       ← (LANGID, CodePage) pairs
    """
    k   = _wz("Translation")
    val = struct.pack("<HH", lang_id, codepage)
    hk  = 6 + len(k)
    p1  = _a4(hk) - hk
    tb  = hk + p1 + len(val)
    t   = _a4(tb)
    return struct.pack("<HHH", t, len(val), 0) + k + bytes(p1) + val + bytes(t - tb)


def _fixed_file_info(fv_ms: int, fv_ls: int, pv_ms: int, pv_ls: int) -> bytes:
    """Return VS_FIXEDFILEINFO (13 DWORDs = 52 bytes)."""
    return struct.pack(
        "<13I",
        0xFEEF04BD,  # dwSignature
        0x00010000,  # dwStrucVersion
        fv_ms, fv_ls,
        pv_ms, pv_ls,
        0x0000003F,  # dwFileFlagsMask
        0x00000000,  # dwFileFlags
        0x00040004,  # dwFileOS     = VOS_NT_WINDOWS32
        0x00000001,  # dwFileType   = VFT_APP
        0x00000000,  # dwFileSubtype
        0x00000000,  # dwFileDateMS
        0x00000000,  # dwFileDateLS
    )


def _parse_version(v: str) -> tuple:
    """
    '10.0.19041.1' → (MS, LS) where MS = (major<<16 | minor),
                                       LS = (build <<16 | revision).
    """
    parts = (str(v).replace(",", ".").split(".") + ["0"] * 4)[:4]
    a, b, c, d = (int(x) for x in parts)
    return (a << 16) | b, (c << 16) | d


# ══════════════════════════════════════════════════════════════════════════════
#  Public: build the complete VS_VERSION_INFO blob
# ══════════════════════════════════════════════════════════════════════════════

def build_version_resource(
    strings:          dict,
    file_version:     str = "1.0.0.0",
    product_version:  Optional[str] = None,
    lang_id:  int = 0x0409,   # 0x0409 = English (United States)
    codepage: int = 0x04B0,   # 0x04B0 = Unicode
) -> bytes:
    """
    Assemble a binary VS_VERSION_INFO blob ready for UpdateResource().

    Parameters
    ----------
    strings         : dict of {FieldName: value} for the StringTable
                      (FileVersion and ProductVersion are added automatically)
    file_version    : dotted version string for VS_FIXEDFILEINFO + StringTable
    product_version : dotted version string; defaults to file_version
    lang_id         : Windows LANGID (default 0x0409 = en-US)
    codepage        : code page (default 0x04B0 = Unicode)
    """
    if product_version is None:
        product_version = file_version

    fv_ms, fv_ls = _parse_version(file_version)
    pv_ms, pv_ls = _parse_version(product_version)

    fixed = _fixed_file_info(fv_ms, fv_ls, pv_ms, pv_ls)   # 52 bytes

    full_strings = {
        "FileVersion":    file_version,
        "ProductVersion": product_version,
    }
    full_strings.update(strings)

    st_key      = f"{lang_id:04X}{codepage:04X}"           # e.g. "040904B0"
    str_entries = b"".join(_string(k, str(v)) for k, v in full_strings.items())
    sfi         = _node("StringFileInfo", _node(st_key, str_entries))
    vfi         = _node("VarFileInfo", _var_translation(lang_id, codepage))
    children    = sfi + vfi

    # VS_VERSION_INFO root node (wType=0 binary; wValueLength=sizeof(FIXEDFILEINFO))
    #   Byte layout (from offset 0):
    #     6  bytes : header (wLength, wValueLength=52, wType=0)
    #    32  bytes : "VS_VERSION_INFO\0"  (16 UTF-16-LE chars)
    #     2  bytes : padding  (38 → 40)
    #    52  bytes : VS_FIXEDFILEINFO
    #     0  bytes : padding  (40+52=92, already aligned)
    #     ?  bytes : StringFileInfo + VarFileInfo children
    k  = _wz("VS_VERSION_INFO")
    hk = 6 + len(k)
    p1 = _a4(hk) - hk
    p2 = _a4(hk + p1 + len(fixed)) - (hk + p1 + len(fixed))
    tb = hk + p1 + len(fixed) + p2 + len(children)
    t  = _a4(tb)

    return (
        struct.pack("<HHH", t, len(fixed), 0)
        + k + bytes(p1) + fixed + bytes(p2) + children + bytes(t - tb)
    )


# ══════════════════════════════════════════════════════════════════════════════
#  PE resource updaters (using Windows API via pywin32)
# ══════════════════════════════════════════════════════════════════════════════

def update_version_info(
    pe_path:         str,
    strings:         dict,
    file_version:    str,
    product_version: Optional[str] = None,
) -> None:
    """Replace/create the RT_VERSION resource in the PE file."""
    blob = build_version_resource(strings, file_version, product_version)
    h = win32api.BeginUpdateResource(pe_path, False)
    try:
        win32api.UpdateResource(h, RT_VERSION, 1, blob)
        win32api.EndUpdateResource(h, False)
    except Exception as exc:
        win32api.EndUpdateResource(h, True)
        raise RuntimeError(f"UpdateResource (version) failed: {exc}") from exc
    print(f"[+] Version info updated ({len(blob)} bytes)  →  {pe_path}")


def embed_icon(
    pe_path:  str,
    ico_path: str,
    group_id: int = 1,
) -> None:
    """
    Embed a .ico file into a PE as RT_ICON + RT_GROUP_ICON resources.

    Each image inside the .ico is stored as a separate RT_ICON resource.
    An RT_GROUP_ICON resource (the icon directory) ties them together —
    this is what Windows reads when it displays the file's icon.

    Parameters
    ----------
    pe_path  : target PE file to patch
    ico_path : source .ico file
    group_id : resource ID for RT_GROUP_ICON  (default 1 = main app icon)
               RT_ICON IDs are derived as  group_id*100 + 1, +2, ...
    """
    ico_data = Path(ico_path).read_bytes()

    # ── Parse ICONDIR (6 bytes) ───────────────────────────────────────────────
    reserved, itype, count = struct.unpack_from("<HHH", ico_data, 0)
    if reserved != 0 or itype != 1:
        raise ValueError(f"Not a valid .ico file: {ico_path}")

    # ── Parse ICONDIRENTRY array (16 bytes each, starts at offset 6) ─────────
    #   BYTE  bWidth       BYTE  bHeight     BYTE  bColorCount  BYTE  bReserved
    #   WORD  wPlanes      WORD  wBitCount   DWORD dwBytesInRes DWORD dwImageOffset
    entries = []
    for i in range(count):
        off = 6 + i * 16
        width, height, clr_cnt, _, planes, bit_cnt, n_bytes, img_off = \
            struct.unpack_from("<BBBB HH II", ico_data, off)
        entries.append({
            "width":     width,
            "height":    height,
            "clr_cnt":   clr_cnt,
            "planes":    planes,
            "bit_cnt":   bit_cnt,
            "n_bytes":   n_bytes,
            "img_data":  ico_data[img_off: img_off + n_bytes],
        })

    # ── Write all RT_ICON resources + RT_GROUP_ICON in one transaction ────────
    #
    #   RT_GROUP_ICON (GRPICONDIR) format:
    #     WORD  reserved, WORD type=1, WORD count
    #     For each image: GRPICONDIRENTRY (14 bytes)
    #       BYTE width, BYTE height, BYTE colorCount, BYTE reserved
    #       WORD planes, WORD bitCount, DWORD bytesInRes, WORD nId  ← WORD not DWORD!
    h = win32api.BeginUpdateResource(pe_path, False)
    try:
        grp_header = struct.pack("<HHH", 0, 1, count)
        grp_entries = b""

        for i, e in enumerate(entries):
            icon_rid = group_id * 100 + i + 1          # e.g. 101, 102, …
            win32api.UpdateResource(h, RT_ICON, icon_rid, e["img_data"])
            grp_entries += struct.pack(
                "<BBBB HH IH",
                e["width"], e["height"], e["clr_cnt"], 0,
                e["planes"], e["bit_cnt"],
                e["n_bytes"],
                icon_rid,
            )

        win32api.UpdateResource(h, RT_GROUP_ICON, group_id, grp_header + grp_entries)
        win32api.EndUpdateResource(h, False)

    except Exception as exc:
        win32api.EndUpdateResource(h, True)
        raise RuntimeError(f"embed_icon failed: {exc}") from exc

    ico_name = Path(ico_path).name
    print(
        f"[+] Icon '{ico_name}' embedded ({count} image(s))"
        f"  →  RT_GROUP_ICON id={group_id}"
    )


def embed_binary_resource(
    pe_path:  str,
    src_path: str,
    res_type: int = RT_RCDATA,
    res_name: int = 101,
) -> None:
    """Embed an arbitrary binary file as a PE resource."""
    p = Path(src_path)
    if not p.exists():
        print(f"[!] Resource file not found, skipped: {src_path}", file=sys.stderr)
        return
    data = p.read_bytes()
    h = win32api.BeginUpdateResource(pe_path, False)
    try:
        win32api.UpdateResource(h, res_type, res_name, data)
        win32api.EndUpdateResource(h, False)
    except Exception as exc:
        win32api.EndUpdateResource(h, True)
        raise RuntimeError(f"UpdateResource (binary) failed: {exc}") from exc
    print(
        f"[+] Embedded '{p.name}' ({len(data) / 1_048_576:.2f} MB)"
        f"  →  type={res_type}, id={res_name}"
    )


# ══════════════════════════════════════════════════════════════════════════════
#  Entry point
# ══════════════════════════════════════════════════════════════════════════════

def main() -> None:
    ap = argparse.ArgumentParser(
        description="Edit PE version metadata / icon / resources from a YAML config.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  python pe_meta_editor.py input.exe profiles/microsoft_svchost.yaml
  python pe_meta_editor.py input.exe profiles/microsoft_svchost.yaml --verbose
""",
    )
    ap.add_argument("input_exe", help="Path to the source PE file to patch")
    ap.add_argument("yaml_file", help="YAML configuration file")
    ap.add_argument("-v", "--verbose", action="store_true",
                    help="Print the version string table before writing")
    args = ap.parse_args()

    target = Path(args.input_exe).resolve()
    if not target.exists():
        sys.exit(f"[!] Input file not found: {target}")

    # ── Load YAML ─────────────────────────────────────────────────────────────
    cfg_path = Path(args.yaml_file)
    if not cfg_path.exists():
        sys.exit(f"[!] Config not found: {cfg_path}")

    with cfg_path.open("r", encoding="utf-8") as f:
        cfg = yaml.safe_load(f)

    # ── Set up working file ───────────────────────────────────────────────────
    # All patching is done on a temp-named copy; the final rename to output
    # happens at the very end so the output name only appears once complete.
    output_name = cfg.get("output")
    if output_name:
        output = (target.parent / output_name).resolve()
    else:
        output = target   # patch in-place

    if output != target:
        work = target.with_name(target.stem + "._work")
        shutil.copy2(target, work)
        print(f"[+] Working copy  {target.name}  →  {work.name}")
    else:
        work = target

    # ── Version information ───────────────────────────────────────────────────
    vi = cfg.get("version_info") or {}
    if vi:
        file_version    = str(vi.pop("FileVersion",    "1.0.0.0"))
        product_version = str(vi.pop("ProductVersion", file_version))
        strings         = {k: str(v) for k, v in vi.items()}

        if args.verbose:
            w = max((len(k) for k in strings), default=16)
            print("[*] Version string table:")
            print(f"    {'FileVersion'   :<{w}} : {file_version}")
            print(f"    {'ProductVersion':<{w}} : {product_version}")
            for k, v in strings.items():
                print(f"    {k:<{w}} : {v}")

        update_version_info(str(work), strings, file_version, product_version)

    # ── Icon resources ────────────────────────────────────────────────────────
    #
    #   YAML supports either a single path string:
    #     icon: "icons/myapp.ico"
    #
    #   Or a list with optional group_id overrides:
    #     icons:
    #       - path: "icons/myapp.ico"
    #         group_id: 1
    #       - path: "icons/other.ico"
    #         group_id: 2
    #
    icon_entry = cfg.get("icon")
    if icon_entry:
        embed_icon(str(work), str(icon_entry))

    for idx, ico in enumerate(cfg.get("icons", []) or [], start=1):
        ico_path = ico.get("path") if isinstance(ico, dict) else str(ico)
        gid      = ico.get("group_id", idx) if isinstance(ico, dict) else idx
        if ico_path:
            embed_icon(str(work), ico_path, group_id=gid)

    # ── Additional binary resources (entropy padding) ─────────────────────────
    for res in cfg.get("add_resources", []) or []:
        src      = res.get("path")
        res_type = int(res.get("type", RT_RCDATA))
        res_name = int(res.get("name", 101))
        if src:
            embed_binary_resource(str(work), src, res_type, res_name)

    # ── Rename to final output name (last step) ───────────────────────────────
    if work != output:
        if output.exists():
            output.unlink()
        os.rename(work, output)
        print(f"\n[+] Done  →  {output.name}")
    else:
        print(f"\n[+] Done  →  {output.name}")
    print("    Right-click → Properties → Details to verify.")


if __name__ == "__main__":
    main()
