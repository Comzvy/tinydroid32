#!/usr/bin/env python3
"""
CLI bridge tool matching TinyDroid32's ApkBridgeBuilder pipeline.
Bridges any 32-bit armeabi-v7a or armeabi APK to run on 64-bit-only Android via TinyDroid32.
"""
import argparse
import hashlib
import os
import struct
import subprocess
import sys
import tempfile
import zipfile
import zlib

PROJ_DIR = os.path.dirname(os.path.abspath(__file__))
HOME = os.environ["HOME"]
DEFAULT_NATIVE_OUT = os.environ.get("TINYDROID32_NATIVE_OUT", os.path.join(HOME, "tmp", "tinydroid32-build", "out"))
DEFAULT_KEYSTORE = os.path.join(PROJ_DIR, "keystore", "tinydroid32.jks")
MARKER = b"TINYDROID32_LIBNAME_SLOT"


def ensure_keystore(keystore_path: str):
    ks_dir = os.path.dirname(keystore_path)
    if ks_dir:
        os.makedirs(ks_dir, exist_ok=True)
    if not os.path.exists(keystore_path):
        subprocess.run([
            "keytool", "-genkeypair", "-v",
            "-keystore", keystore_path,
            "-alias", "tinydroid32",
            "-keyalg", "RSA", "-keysize", "2048",
            "-validity", "10000",
            "-storepass", "tinydroid32",
            "-keypass", "tinydroid32",
            "-dname", "CN=TinyDroid32, OU=Emulator, O=TinyDroid32, L=ID, S=ID, C=ID",
        ], check=True)


def is_arm32_elf(data: bytes) -> bool:
    return (
        len(data) >= 20
        and data[:4] == b"\x7fELF"
        and data[4] == 1
        and data[5] == 1
        and struct.unpack_from("<H", data, 18)[0] == 40
    )


def _read_uleb128(buf: bytes, off: int):
    res, shift = 0, 0
    while off < len(buf):
        b = buf[off]
        off += 1
        res |= (b & 0x7F) << shift
        if not (b & 0x80):
            return res, off
        shift += 7
    return res, off


def _dalvik_insn_width(dex: bytes, insn_byte_off: int) -> int:
    w0 = struct.unpack_from("<H", dex, insn_byte_off)[0]
    op = w0 & 0xFF
    if op == 0x00:
        if w0 == 0x0100:
            size = struct.unpack_from("<H", dex, insn_byte_off + 2)[0]
            return size * 2 + 4
        if w0 == 0x0200:
            size = struct.unpack_from("<H", dex, insn_byte_off + 2)[0]
            return size * 4 + 2
        if w0 == 0x0300:
            elem_w, size = struct.unpack_from("<HI", dex, insn_byte_off + 2)
            return (elem_w * size + 1) // 2 + 4
        return 1
    if op == 0x18:
        return 5
    if op in (0x03, 0x06, 0x09, 0x14, 0x17, 0x1B, 0x24, 0x25, 0x26, 0x2A, 0x2B, 0x2C) or (
        0x6E <= op <= 0x72 or 0x74 <= op <= 0x78
    ):
        return 3
    if op in (0x02, 0x05, 0x08, 0x13, 0x15, 0x16, 0x19, 0x1A, 0x1C, 0x1F, 0x20, 0x22, 0x23, 0x29) or (
        0x2D <= op <= 0x6D or 0x90 <= op <= 0xAF or 0xD0 <= op <= 0xE2
    ):
        return 2
    return 1


def patch_dex_cpu_features(dex_bytes: bytes) -> tuple[bytes, int]:
    if len(dex_bytes) < 112 or dex_bytes[:4] != b"dex\n":
        return dex_bytes, 0

    str_cnt, str_off = struct.unpack_from("<II", dex_bytes, 56)
    type_cnt, type_off = struct.unpack_from("<II", dex_bytes, 64)
    meth_cnt, meth_off = struct.unpack_from("<II", dex_bytes, 88)
    cls_cnt, cls_off = struct.unpack_from("<II", dex_bytes, 96)

    idx_cpuinfo = -1
    idx_contains = -1
    idx_string_type_str = -1
    feat_str_idx = set()

    for i in range(str_cnt):
        off = struct.unpack_from("<I", dex_bytes, str_off + i * 4)[0]
        _, p = _read_uleb128(dex_bytes, off)
        end = dex_bytes.find(0, p)
        if end < 0:
            continue
        length = end - p
        if length < 3 or length > 24:
            continue
        s = dex_bytes[p:end].decode("utf-8", "replace")
        if s == "/proc/cpuinfo":
            idx_cpuinfo = i
        elif s == "contains":
            idx_contains = i
        elif s == "Ljava/lang/String;":
            idx_string_type_str = i
        elif s in ("vfpv3", "neon", "vfp"):
            feat_str_idx.add(i)

    if idx_cpuinfo < 0 or idx_contains < 0 or idx_string_type_str < 0 or not feat_str_idx:
        return dex_bytes, 0

    string_type_idx = -1
    for i in range(type_cnt):
        if struct.unpack_from("<I", dex_bytes, type_off + i * 4)[0] == idx_string_type_str:
            string_type_idx = i
            break
    if string_type_idx < 0:
        return dex_bytes, 0

    string_contains_meth_ids = set()
    for i in range(meth_cnt):
        c_idx, _, n_idx = struct.unpack_from("<HHI", dex_bytes, meth_off + i * 8)
        if c_idx == string_type_idx and n_idx == idx_contains:
            string_contains_meth_ids.add(i)
    if not string_contains_meth_ids:
        return dex_bytes, 0

    dex = bytearray(dex_bytes)
    patched = 0

    for i in range(cls_cnt):
        cd_off = struct.unpack_from("<I", dex, cls_off + i * 32 + 24)[0]
        if cd_off == 0:
            continue
        off = cd_off
        sf, off = _read_uleb128(dex, off)
        inf, off = _read_uleb128(dex, off)
        dm, off = _read_uleb128(dex, off)
        vm, off = _read_uleb128(dex, off)
        for _ in range(sf + inf):
            _, off = _read_uleb128(dex, off)
            _, off = _read_uleb128(dex, off)
        for _ in range(dm + vm):
            _, off = _read_uleb128(dex, off)
            _, off = _read_uleb128(dex, off)
            code_off, off = _read_uleb128(dex, off)
            if code_off == 0:
                continue
            insns_size = struct.unpack_from("<I", dex, code_off + 12)[0]
            insns_base = code_off + 16

            has_cpuinfo = False
            pc = 0
            while pc < insns_size:
                w0 = struct.unpack_from("<H", dex, insns_base + pc * 2)[0]
                w = max(1, _dalvik_insn_width(dex, insns_base + pc * 2))
                if (w0 & 0xFF) == 0x1A and pc + 1 < insns_size:
                    if struct.unpack_from("<H", dex, insns_base + (pc + 1) * 2)[0] == idx_cpuinfo:
                        has_cpuinfo = True
                        break
                pc += w
            if not has_cpuinfo:
                continue

            pc = 0
            while pc < insns_size:
                w = max(1, _dalvik_insn_width(dex, insns_base + pc * 2))
                if pc + 8 <= insns_size:
                    op0 = dex[insns_base + pc * 2]
                    str_idx = struct.unpack_from("<H", dex, insns_base + (pc + 1) * 2)[0]
                    op2 = dex[insns_base + (pc + 2) * 2]
                    meth_idx = struct.unpack_from("<H", dex, insns_base + (pc + 3) * 2)[0]
                    w5 = struct.unpack_from("<H", dex, insns_base + (pc + 5) * 2)[0]
                    op5 = w5 & 0xFF
                    vr = w5 >> 8
                    w6 = struct.unpack_from("<H", dex, insns_base + (pc + 6) * 2)[0]
                    op6 = w6 & 0xFF
                    rel = struct.unpack_from("<h", dex, insns_base + (pc + 7) * 2)[0]
                    if (
                        op0 == 0x1A and str_idx in feat_str_idx
                        and op2 == 0x6E and meth_idx in string_contains_meth_ids
                        and op5 == 0x0A
                        and op6 == 0x38 and ((w6 >> 8) & 0xFF) == vr and rel > 0
                    ):
                        patch_off = insns_base + (pc + 6) * 2
                        dex[patch_off:patch_off + 4] = b"\x00\x00\x00\x00"
                        patched += 1
                pc += w

    if patched > 0:
        dex[12:32] = hashlib.sha1(dex[32:]).digest()
        struct.pack_into("<I", dex, 8, zlib.adler32(dex[12:]) & 0xFFFFFFFF)
    return bytes(dex), patched


def patch_manifest_target_sdk(axml: bytes, min_target_sdk: int = 24) -> bytes:
    if len(axml) < 8:
        return axml
    ftype, fhdr, _ = struct.unpack_from("<HHI", axml, 0)
    if ftype != 0x0003 or fhdr != 8:
        return axml

    res_ids = []
    target_off = -1
    target_val = 0
    min_off = -1
    min_val = 0

    pos = 8
    while pos + 8 <= len(axml):
        ctype, hsz, csz = struct.unpack_from("<HHI", axml, pos)
        if csz < 8 or pos + csz > len(axml):
            break
        if ctype == 0x0180:
            cnt = (csz - hsz) // 4
            if cnt > 0 and pos + hsz + cnt * 4 <= len(axml):
                res_ids = list(struct.unpack_from(f"<{cnt}I", axml, pos + hsz))
        elif ctype == 0x0102 and pos + hsz + 14 <= len(axml):
            attr_start, attr_sz, attr_cnt = struct.unpack_from("<HHH", axml, pos + hsz + 8)
            a_base = pos + hsz + attr_start
            for i in range(attr_cnt):
                a_off = a_base + i * attr_sz
                if a_off + 20 > pos + csz or attr_sz < 20:
                    break
                _, name_idx, _, _, _, dtype, data = struct.unpack_from("<iiiHBBI", axml, a_off)
                if 0 <= name_idx < len(res_ids) and dtype in (0x10, 0x11):
                    rid = res_ids[name_idx]
                    if rid == 0x01010270:
                        target_off = a_off + 16
                        target_val = data
                    elif rid == 0x0101020c:
                        min_off = a_off + 16
                        min_val = data
        pos += csz

    patch_off = -1
    if target_off >= 0 and target_val < min_target_sdk:
        patch_off = target_off
    elif target_off < 0 and min_off >= 0 and min_val < min_target_sdk:
        patch_off = min_off
    if patch_off < 0:
        return axml

    out = bytearray(axml)
    struct.pack_into("<I", out, patch_off, min_target_sdk)
    return bytes(out)


def patch_shim(template: bytes, lib_name: str) -> bytes:
    idx = template.find(MARKER)
    if idx < 0:
        raise RuntimeError("TINYDROID32_LIBNAME_SLOT not found in shim_arm64.so")
    bname = lib_name.encode("utf-8")
    if len(bname) >= 127:
        raise ValueError(f"Library name too long: {lib_name}")
    out = bytearray(template)
    out[idx:idx + 128] = b"\x00" * 128
    out[idx:idx + len(bname)] = bname
    return bytes(out)


def bridge(src_apk: str, out_apk: str, native_out: str, keystore_path: str):
    if not os.path.isfile(src_apk):
        raise FileNotFoundError(f"Input APK not found: {src_apk}")

    with open(os.path.join(native_out, "shim_arm64.so"), "rb") as f:
        shim_tpl = f.read()
    with open(os.path.join(native_out, "libtinydroid32.so"), "rb") as f:
        core_so = f.read()
    with open(os.path.join(native_out, "libc++_shared.so"), "rb") as f:
        cxx_so = f.read()

    ensure_keystore(keystore_path)
    out_dir = os.path.dirname(os.path.abspath(out_apk))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="tinydroid32-bridge-") as tmp_dir:
        unsigned = os.path.join(tmp_dir, "bridge_unsigned.apk")
        aligned = os.path.join(tmp_dir, "bridge_aligned.apk")

        relocated = []
        with zipfile.ZipFile(src_apk, "r") as zin:
            names = [i.filename for i in zin.infolist() if not i.is_dir()]
            has_v7a = any(n.startswith("lib/armeabi-v7a/") and n.endswith(".so") for n in names)
            has_armeabi = any(n.startswith("lib/armeabi/") and n.endswith(".so") for n in names)
            if not has_v7a and not has_armeabi:
                raise RuntimeError(f"No 32-bit ARM native libraries (armeabi-v7a or armeabi) found in {src_apk}")
            source_abi = "lib/armeabi-v7a/" if has_v7a else "lib/armeabi/"
            relocated_set = {n[len(source_abi):] for n in names if n.startswith(source_abi) and n.endswith(".so")}

            with zipfile.ZipFile(unsigned, "w", allowZip64=True) as zout:
                for info in zin.infolist():
                    if info.is_dir():
                        continue
                    name = info.filename
                    if name.startswith("META-INF/") and (
                        name.endswith((".SF", ".RSA", ".DSA", ".EC")) or name == "META-INF/MANIFEST.MF"
                    ):
                        continue
                    if name.startswith(("lib/x86/", "lib/x86_64/", "lib/mips/", "lib/mips64/")):
                        continue
                    if has_v7a and name.startswith("lib/armeabi/"):
                        continue
                    if not has_v7a and name.startswith("lib/armeabi-v7a/"):
                        continue
                    if name.startswith("lib/arm64-v8a/"):
                        lib_name = name[len("lib/arm64-v8a/"):]
                        if lib_name in ("libtinydroid32.so", "libc++_shared.so") or lib_name in relocated_set:
                            continue
                    if name.startswith(source_abi) and name.endswith(".so"):
                        lib_name = name[len(source_abi):]
                        relocated.append(lib_name)
                        lib_bytes = zin.read(info)
                        abi_dir = "armeabi-v7a" if has_v7a else "armeabi"
                        real_name = f"assets/libs/{abi_dir}/{lib_name}"
                        if real_name in names:
                            with zipfile.ZipFile(src_apk, "r") as zreal:
                                cand = zreal.read(real_name)
                            if len(cand) > len(lib_bytes) and is_arm32_elf(cand):
                                lib_bytes = cand
                        zout.writestr("assets/tinydroid32/armeabi-v7a/" + lib_name,
                                      lib_bytes, compress_type=zipfile.ZIP_STORED)
                        continue
                    if name == "AndroidManifest.xml":
                        zout.writestr("AndroidManifest.xml", patch_manifest_target_sdk(zin.read(name)),
                                      compress_type=zipfile.ZIP_DEFLATED)
                        continue
                    if "/" not in name and name.startswith("classes") and name.endswith(".dex"):
                        patched_dex, n_patched = patch_dex_cpu_features(zin.read(info))
                        if n_patched > 0:
                            print(f"Patched {n_patched} Java /proc/cpuinfo VFP/NEON checks in {name}")
                            zout.writestr(name, patched_dex, compress_type=zipfile.ZIP_DEFLATED)
                        else:
                            zout.writestr(info, patched_dex)
                        continue
                    zout.writestr(info, zin.read(name))

                zout.writestr("lib/arm64-v8a/libtinydroid32.so", core_so, compress_type=zipfile.ZIP_STORED)
                zout.writestr("lib/arm64-v8a/libc++_shared.so", cxx_so, compress_type=zipfile.ZIP_STORED)
                for lib_name in relocated:
                    if lib_name in ("libc++_shared.so", "libtinydroid32.so"):
                        continue
                    zout.writestr("lib/arm64-v8a/" + lib_name,
                                  patch_shim(shim_tpl, lib_name), compress_type=zipfile.ZIP_STORED)

        print(f"Relocated {len(relocated)} {source_abi.strip('/')} libs: {relocated}")
        try:
            subprocess.run(["zipalign", "-f", "-P", "16", "4", unsigned, aligned], check=True)
        except subprocess.CalledProcessError:
            subprocess.run(["zipalign", "-f", "-p", "4", unsigned, aligned], check=True)
        subprocess.run([
            "apksigner", "sign",
            "--ks", keystore_path,
            "--ks-key-alias", "tinydroid32",
            "--ks-pass", "pass:tinydroid32",
            "--key-pass", "pass:tinydroid32",
            "--out", out_apk,
            aligned,
        ], check=True)
    print(f"SUCCESS: {out_apk} ({os.path.getsize(out_apk) / (1024*1024):.2f} MB)")


def main():
    parser = argparse.ArgumentParser(
        description="Bridge any 32-bit ARM Android APK to run on 64-bit-only Android via TinyDroid32."
    )
    parser.add_argument("input_apk", help="Path to source 32-bit APK")
    parser.add_argument("output_apk", nargs="?", default=None,
                        help="Path to output bridged APK (default: <input_stem>-TinyDroid32.apk)")
    parser.add_argument("--native-out", default=DEFAULT_NATIVE_OUT,
                        help="Directory containing libtinydroid32.so, libc++_shared.so, shim_arm64.so")
    parser.add_argument("--keystore", default=DEFAULT_KEYSTORE,
                        help="Signing keystore path (auto-generated if missing)")
    args = parser.parse_args()

    out_apk = args.output_apk
    if not out_apk:
        stem, ext = os.path.splitext(args.input_apk)
        out_apk = f"{stem}-TinyDroid32{ext or '.apk'}"

    bridge(args.input_apk, out_apk, os.path.abspath(args.native_out), os.path.abspath(args.keystore))


if __name__ == "__main__":
    main()
