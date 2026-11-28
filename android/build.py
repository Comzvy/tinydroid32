#!/usr/bin/env python3
"""
Build script for TinyDroid32.apk (lightweight ARM32-on-ARM64 Emulator & Bridge).
"""
import argparse
import os
import re
import shutil
import subprocess
import sys
import zipfile

PROJ_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_DIR = os.path.dirname(PROJ_DIR)
RES_DIR = os.path.join(PROJ_DIR, "res")
SRC_DIR = os.path.join(PROJ_DIR, "src")
BUILD_DIR = os.path.join(PROJ_DIR, "build")
KEYSTORE_DIR = os.path.join(PROJ_DIR, "keystore")
KEYSTORE_PATH = os.path.join(KEYSTORE_DIR, "tinydroid32.jks")

HOME = os.environ["HOME"]


def find_android_jar(explicit_path=None):
    if explicit_path:
        if os.path.exists(explicit_path):
            return explicit_path
        raise FileNotFoundError(f"ANDROID_JAR not found: {explicit_path}")
    env_jar = os.environ.get("ANDROID_JAR")
    if env_jar and os.path.exists(env_jar):
        return env_jar

    sdk_roots = [
        os.environ.get("ANDROID_HOME"),
        os.environ.get("ANDROID_SDK_ROOT"),
        os.path.join(HOME, ".android-sdk"),
    ]
    candidates = []
    for root in sdk_roots:
        if not root:
            continue
        pdir = os.path.join(root, "platforms")
        if not os.path.isdir(pdir):
            continue
        for entry in os.listdir(pdir):
            jar = os.path.join(pdir, entry, "android.jar")
            if os.path.isfile(jar):
                m = re.match(r"android-(\d+)", entry)
                api = int(m.group(1)) if m else 0
                candidates.append((api, entry, jar))
    if not candidates:
        raise FileNotFoundError("Could not locate android.jar; pass --android-jar or set ANDROID_HOME")
    candidates.sort(key=lambda x: (x[0], x[1]), reverse=True)
    return candidates[0][2]


def run(cmd):
    print("+", " ".join(cmd))
    subprocess.run(cmd, check=True)


def run_zipalign(src_apk, dst_apk):
    try:
        run(["zipalign", "-f", "-P", "16", "4", src_apk, dst_apk])
    except subprocess.CalledProcessError:
        run(["zipalign", "-f", "-p", "4", src_apk, dst_apk])


def ensure_keystore():
    os.makedirs(KEYSTORE_DIR, exist_ok=True)
    if not os.path.exists(KEYSTORE_PATH):
        run([
            "keytool", "-genkeypair", "-v",
            "-keystore", KEYSTORE_PATH,
            "-alias", "tinydroid32",
            "-keyalg", "RSA", "-keysize", "2048",
            "-validity", "10000",
            "-storepass", "tinydroid32",
            "-keypass", "tinydroid32",
            "-dname", "CN=TinyDroid32, OU=Emulator, O=TinyDroid32, L=ID, S=ID, C=ID",
        ])


def main():
    default_out = os.environ.get("TINYDROID32_OUT_APK", os.path.join(REPO_DIR, "dist", "TinyDroid32.apk"))
    default_native = os.environ.get("TINYDROID32_NATIVE_OUT", os.path.join(HOME, "tmp", "tinydroid32-build", "out"))

    parser = argparse.ArgumentParser(description="Build TinyDroid32.apk")
    parser.add_argument("--out", default=default_out, help="Output APK path")
    parser.add_argument("--native-out", default=default_native, help="Directory containing built native .so files")
    parser.add_argument("--android-jar", default=None, help="Path to android.jar")
    args = parser.parse_args()

    out_apk = os.path.abspath(args.out)
    native_out = os.path.abspath(args.native_out)
    android_jar = find_android_jar(args.android_jar)

    for req in (
        os.path.join(native_out, "libtinydroid32.so"),
        os.path.join(native_out, "libc++_shared.so"),
        os.path.join(native_out, "shim_arm64.so"),
    ):
        if not os.path.exists(req):
            print(f"ERROR: missing native artifact {req}", file=sys.stderr)
            sys.exit(1)

    if os.path.exists(BUILD_DIR):
        shutil.rmtree(BUILD_DIR)
    os.makedirs(os.path.join(BUILD_DIR, "gen"), exist_ok=True)
    os.makedirs(os.path.join(BUILD_DIR, "classes"), exist_ok=True)
    os.makedirs(os.path.join(BUILD_DIR, "dex"), exist_ok=True)
    if os.path.dirname(out_apk):
        os.makedirs(os.path.dirname(out_apk), exist_ok=True)

    ensure_keystore()

    res_zip = os.path.join(BUILD_DIR, "res.zip")
    base_apk = os.path.join(BUILD_DIR, "base.apk")
    unsigned_apk = os.path.join(BUILD_DIR, "unsigned.apk")
    aligned_apk = os.path.join(BUILD_DIR, "aligned.apk")

    run(["aapt2", "compile", "--dir", RES_DIR, "-o", res_zip])
    run([
        "aapt2", "link",
        "-I", android_jar,
        "--manifest", os.path.join(PROJ_DIR, "AndroidManifest.xml"),
        "-o", base_apk,
        "--java", os.path.join(BUILD_DIR, "gen"),
        "--min-sdk-version", "24",
        "--target-sdk-version", "35",
        res_zip,
    ])

    java_files = []
    for d in (SRC_DIR, os.path.join(BUILD_DIR, "gen")):
        for root, _, files in os.walk(d):
            for f in files:
                if f.endswith(".java"):
                    java_files.append(os.path.join(root, f))

    run([
        "javac", "--release", "11",
        "-cp", android_jar,
        "-d", os.path.join(BUILD_DIR, "classes"),
    ] + java_files)

    class_files = []
    for root, _, files in os.walk(os.path.join(BUILD_DIR, "classes")):
        for f in files:
            if f.endswith(".class"):
                class_files.append(os.path.join(root, f))

    run([
        "d8", "--min-api", "24",
        "--lib", android_jar,
        "--output", os.path.join(BUILD_DIR, "dex"),
    ] + class_files)

    dex_path = os.path.join(BUILD_DIR, "dex", "classes.dex")
    with zipfile.ZipFile(base_apk, "r") as zin, \
         zipfile.ZipFile(unsigned_apk, "w", allowZip64=True) as zout:
        for item in zin.infolist():
            zout.writestr(item, zin.read(item.filename))
        zout.write(dex_path, "classes.dex", compress_type=zipfile.ZIP_DEFLATED)
        zout.write(os.path.join(native_out, "libtinydroid32.so"),
                   "lib/arm64-v8a/libtinydroid32.so", compress_type=zipfile.ZIP_STORED)
        zout.write(os.path.join(native_out, "libc++_shared.so"),
                   "lib/arm64-v8a/libc++_shared.so", compress_type=zipfile.ZIP_STORED)
        zout.write(os.path.join(native_out, "shim_arm64.so"),
                   "assets/shim_arm64.so", compress_type=zipfile.ZIP_STORED)

    run_zipalign(unsigned_apk, aligned_apk)
    run([
        "apksigner", "sign",
        "--ks", KEYSTORE_PATH,
        "--ks-key-alias", "tinydroid32",
        "--ks-pass", "pass:tinydroid32",
        "--key-pass", "pass:tinydroid32",
        "--out", out_apk,
        aligned_apk,
    ])

    for tmp in (base_apk, unsigned_apk, aligned_apk):
        if os.path.exists(tmp):
            os.remove(tmp)

    size_mb = os.path.getsize(out_apk) / (1024 * 1024)
    print(f"SUCCESS: Built {out_apk} ({size_mb:.2f} MB)")


if __name__ == "__main__":
    main()
