#!/usr/bin/env python3
"""
CLI bridge tool matching TinyDroid32's ApkBridgeBuilder pipeline.
Bridges any 32-bit armeabi-v7a or armeabi APK to run on 64-bit-only Android via TinyDroid32.
"""
import argparse
import os
import struct
import subprocess
import sys
import tempfile
import zipfile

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
                        zout.writestr("assets/tinydroid32/armeabi-v7a/" + lib_name,
                                      zin.read(name), compress_type=zipfile.ZIP_STORED)
                        continue
                    if name == "AndroidManifest.xml":
                        zout.writestr("AndroidManifest.xml", patch_manifest_target_sdk(zin.read(name)),
                                      compress_type=zipfile.ZIP_DEFLATED)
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
