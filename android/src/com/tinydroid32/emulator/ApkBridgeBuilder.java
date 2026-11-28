package com.tinydroid32.emulator;

import android.content.Context;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.zip.Adler32;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

public final class ApkBridgeBuilder {

    public interface ProgressListener {
        void onProgress(int pct, String status);
    }

    private static final byte[] SLOT_MARKER = "TINYDROID32_LIBNAME_SLOT".getBytes(StandardCharsets.US_ASCII);
    private static final int PAGE_ALIGN_16K = 16384;
    private static final int MIN_TARGET_SDK = 24;

    private static final class CountingOutputStream extends FilterOutputStream {
        long count = 0;

        CountingOutputStream(OutputStream out) {
            super(out);
        }

        @Override
        public void write(int b) throws IOException {
            out.write(b);
            count++;
        }

        @Override
        public void write(byte[] b, int off, int len) throws IOException {
            out.write(b, off, len);
            count += len;
        }
    }

    public static File bridgeApk(Context ctx, File srcApk, File outApk, ProgressListener cb) throws Exception {
        if (cb != null) cb.onProgress(5, "Inspecting " + srcApk.getName() + "...");

        String nativeLibDir = ctx.getApplicationInfo().nativeLibraryDir;
        File coreLib = new File(nativeLibDir, "libtinydroid32.so");
        File cxxLib = new File(nativeLibDir, "libc++_shared.so");
        if (!coreLib.exists()) throw new IllegalStateException("Missing libtinydroid32.so in " + nativeLibDir);

        byte[] shimTemplate;
        try (InputStream is = ctx.getAssets().open("shim_arm64.so")) {
            shimTemplate = readAll(is);
        }

        if (outApk.getParentFile() != null) {
            outApk.getParentFile().mkdirs();
        }
        File unsignedTmp = new File(outApk.getParentFile(), outApk.getName() + ".unsigned");
        List<String> relocatedLibs = new ArrayList<>();

        try (ZipFile zf = new ZipFile(srcApk)) {
            boolean hasV7a = false;
            boolean hasArmeabi = false;
            Set<String> relocatedSet = new HashSet<>();

            Enumeration<? extends ZipEntry> preEn = zf.entries();
            while (preEn.hasMoreElements()) {
                ZipEntry e = preEn.nextElement();
                if (e.isDirectory()) continue;
                String name = e.getName();
                if (name.startsWith("lib/armeabi-v7a/") && name.endsWith(".so")) {
                    hasV7a = true;
                } else if (name.startsWith("lib/armeabi/") && name.endsWith(".so")) {
                    hasArmeabi = true;
                }
            }

            if (!hasV7a && !hasArmeabi) {
                throw new IllegalStateException("No 32-bit ARM native libraries (armeabi-v7a or armeabi) found in " + srcApk.getName());
            }
            String sourceAbiPrefix = hasV7a ? "lib/armeabi-v7a/" : "lib/armeabi/";

            preEn = zf.entries();
            while (preEn.hasMoreElements()) {
                ZipEntry e = preEn.nextElement();
                if (!e.isDirectory() && e.getName().startsWith(sourceAbiPrefix) && e.getName().endsWith(".so")) {
                    relocatedSet.add(e.getName().substring(sourceAbiPrefix.length()));
                }
            }

            CountingOutputStream counter = new CountingOutputStream(new FileOutputStream(unsignedTmp));
            try (ZipOutputStream zos = new ZipOutputStream(counter)) {
                int total = zf.size();
                int count = 0;
                Enumeration<? extends ZipEntry> en = zf.entries();
                byte[] buf = new byte[65536];

                while (en.hasMoreElements()) {
                    ZipEntry e = en.nextElement();
                    count++;
                    if (e.isDirectory()) continue;
                    String name = e.getName();

                    // Strip old v1 signatures and non-target ABI native libs
                    if (name.startsWith("META-INF/") && (name.endsWith(".SF") || name.endsWith(".RSA")
                            || name.endsWith(".DSA") || name.endsWith(".EC") || name.equals("META-INF/MANIFEST.MF"))) {
                        continue;
                    }
                    if (name.startsWith("lib/x86/") || name.startsWith("lib/x86_64/")
                            || name.startsWith("lib/mips/") || name.startsWith("lib/mips64/")) {
                        continue;
                    }
                    if (hasV7a && name.startsWith("lib/armeabi/")) {
                        continue;
                    }
                    if (!hasV7a && name.startsWith("lib/armeabi-v7a/")) {
                        continue;
                    }
                    if (name.startsWith("lib/arm64-v8a/")) {
                        String libName = name.substring("lib/arm64-v8a/".length());
                        if (libName.equals("libtinydroid32.so") || libName.equals("libc++_shared.so")
                                || relocatedSet.contains(libName)) {
                            continue;
                        }
                    }
                    if (name.startsWith(sourceAbiPrefix) && name.endsWith(".so")) {
                        String libName = name.substring(sourceAbiPrefix.length());
                        relocatedLibs.add(libName);
                        if (cb != null) cb.onProgress(10 + (count * 55) / Math.max(total, 1), "Relocating " + libName);
                        byte[] libBytes;
                        try (InputStream is = zf.getInputStream(e)) {
                            libBytes = readAll(is);
                        }
                        String abiDir = hasV7a ? "armeabi-v7a" : "armeabi";
                        ZipEntry realEntry = zf.getEntry("assets/libs/" + abiDir + "/" + libName);
                        if (realEntry != null && !realEntry.isDirectory() && realEntry.getSize() > libBytes.length) {
                            byte[] candidate;
                            try (InputStream ris = zf.getInputStream(realEntry)) {
                                candidate = readAll(ris);
                            }
                            if (isArm32Elf(candidate)) {
                                libBytes = candidate;
                            }
                        }
                        writeAlignedStoredEntry(zos, counter, "assets/tinydroid32/armeabi-v7a/" + libName, libBytes, 4);
                        continue;
                    }

                    if (name.equals("AndroidManifest.xml")) {
                        byte[] manifestBytes;
                        try (InputStream is = zf.getInputStream(e)) {
                            manifestBytes = patchManifestTargetSdk(readAll(is));
                        }
                        ZipEntry outE = new ZipEntry(name);
                        outE.setMethod(ZipEntry.DEFLATED);
                        zos.putNextEntry(outE);
                        zos.write(manifestBytes);
                        zos.closeEntry();
                        continue;
                    }
                    if (!name.contains("/") && name.startsWith("classes") && name.endsWith(".dex")) {
                        byte[] dexBytes;
                        try (InputStream is = zf.getInputStream(e)) {
                            dexBytes = patchDexCpuFeatures(readAll(is));
                        }
                        ZipEntry outE = new ZipEntry(name);
                        outE.setMethod(ZipEntry.DEFLATED);
                        zos.putNextEntry(outE);
                        zos.write(dexBytes);
                        zos.closeEntry();
                        continue;
                    }

                    // Preserve compression mode (STORED vs DEFLATED) for fast pass-through
                    ZipEntry outE = new ZipEntry(name);
                    if (e.getMethod() == ZipEntry.STORED) {
                        outE.setMethod(ZipEntry.STORED);
                        outE.setSize(e.getSize());
                        outE.setCompressedSize(e.getSize());
                        outE.setCrc(e.getCrc());
                    } else {
                        outE.setMethod(ZipEntry.DEFLATED);
                    }
                    zos.putNextEntry(outE);
                    try (InputStream is = zf.getInputStream(e)) {
                        int r;
                        while ((r = is.read(buf)) > 0) {
                            zos.write(buf, 0, r);
                        }
                    }
                    zos.closeEntry();

                    if (cb != null && (count % 25 == 0)) {
                        cb.onProgress(10 + (count * 55) / Math.max(total, 1), "Copying assets (" + count + "/" + total + ")...");
                    }
                }

                if (cb != null) cb.onProgress(70, "Injecting TinyDroid32 ARM64 runtime...");
                writeAlignedStoredEntry(zos, counter, "lib/arm64-v8a/libtinydroid32.so", readFile(coreLib), PAGE_ALIGN_16K);
                if (cxxLib.exists()) {
                    writeAlignedStoredEntry(zos, counter, "lib/arm64-v8a/libc++_shared.so", readFile(cxxLib), PAGE_ALIGN_16K);
                }
                for (String libName : relocatedLibs) {
                    if (libName.equals("libc++_shared.so") || libName.equals("libtinydroid32.so")) {
                        continue;
                    }
                    byte[] patched = patchShim(shimTemplate, libName);
                    writeAlignedStoredEntry(zos, counter, "lib/arm64-v8a/" + libName, patched, PAGE_ALIGN_16K);
                }
            }
        }

        if (cb != null) cb.onProgress(85, "Signing APK (Scheme v2)...");
        signApkV2(ctx, unsignedTmp, outApk);
        unsignedTmp.delete();

        if (cb != null) cb.onProgress(100, "Ready: " + outApk.getName());
        return outApk;
    }

    private static boolean isArm32Elf(byte[] data) {
        if (data == null || data.length < 20) return false;
        if (data[0] != 0x7f || data[1] != 'E' || data[2] != 'L' || data[3] != 'F') return false;
        if (data[4] != 1 || data[5] != 1) return false;
        int eMachine = (data[18] & 0xFF) | ((data[19] & 0xFF) << 8);
        return eMachine == 40;
    }

    private static byte[] patchManifestTargetSdk(byte[] axml) {
        if (axml == null || axml.length < 8) return axml;
        ByteBuffer bb = ByteBuffer.wrap(axml).order(ByteOrder.LITTLE_ENDIAN);
        int fileType = bb.getShort(0) & 0xFFFF;
        int fileHdr = bb.getShort(2) & 0xFFFF;
        if (fileType != 0x0003 || fileHdr != 8) return axml;

        int[] resIds = new int[0];
        int targetOff = -1;
        int targetVal = 0;
        int minOff = -1;
        int minVal = 0;

        int pos = 8;
        while (pos + 8 <= axml.length) {
            int ctype = bb.getShort(pos) & 0xFFFF;
            int hsz = bb.getShort(pos + 2) & 0xFFFF;
            int csz = bb.getInt(pos + 4);
            if (csz < 8 || pos + csz > axml.length) break;

            if (ctype == 0x0180) { // RES_XML_RESOURCE_MAP_TYPE
                int cnt = (csz - hsz) / 4;
                if (cnt > 0 && pos + hsz + cnt * 4 <= axml.length) {
                    resIds = new int[cnt];
                    for (int i = 0; i < cnt; i++) {
                        resIds[i] = bb.getInt(pos + hsz + i * 4);
                    }
                }
            } else if (ctype == 0x0102 && pos + hsz + 14 <= axml.length) { // RES_XML_START_ELEMENT_TYPE
                int attrStart = bb.getShort(pos + hsz + 8) & 0xFFFF;
                int attrSize = bb.getShort(pos + hsz + 10) & 0xFFFF;
                int attrCount = bb.getShort(pos + hsz + 12) & 0xFFFF;
                int aBase = pos + hsz + attrStart;
                for (int i = 0; i < attrCount; i++) {
                    int aOff = aBase + i * attrSize;
                    if (aOff + 20 > pos + csz || attrSize < 20) break;
                    int nameIdx = bb.getInt(aOff + 4);
                    int dataType = bb.get(aOff + 15) & 0xFF;
                    int data = bb.getInt(aOff + 16);
                    if (nameIdx >= 0 && nameIdx < resIds.length && (dataType == 0x10 || dataType == 0x11)) {
                        int rid = resIds[nameIdx];
                        if (rid == 0x01010270) {
                            targetOff = aOff + 16;
                            targetVal = data;
                        } else if (rid == 0x0101020c) {
                            minOff = aOff + 16;
                            minVal = data;
                        }
                    }
                }
            }
            pos += csz;
        }

        int patchOff = -1;
        if (targetOff >= 0 && targetVal < MIN_TARGET_SDK) {
            patchOff = targetOff;
        } else if (targetOff < 0 && minOff >= 0 && minVal < MIN_TARGET_SDK) {
            patchOff = minOff;
        }
        if (patchOff < 0) return axml;

        byte[] out = axml.clone();
        ByteBuffer.wrap(out).order(ByteOrder.LITTLE_ENDIAN).putInt(patchOff, MIN_TARGET_SDK);
        return out;
    }

    private static byte[] patchShim(byte[] template, String libName) {
        byte[] out = template.clone();
        byte[] nameBytes = libName.getBytes(StandardCharsets.UTF_8);
        if (nameBytes.length >= 127) throw new IllegalArgumentException("Library name too long: " + libName);
        int idx = indexOf(out, SLOT_MARKER);
        if (idx < 0) throw new IllegalStateException("TINYDROID32_LIBNAME_SLOT not found in shim_arm64.so");
        Arrays.fill(out, idx, idx + 128, (byte) 0);
        System.arraycopy(nameBytes, 0, out, idx, nameBytes.length);
        return out;
    }

    private static int indexOf(byte[] hay, byte[] needle) {
        outer:
        for (int i = 0; i <= hay.length - needle.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (hay[i + j] != needle[j]) continue outer;
            }
            return i;
        }
        return -1;
    }

    private static void writeAlignedStoredEntry(ZipOutputStream zos, CountingOutputStream counter,
                                                String name, byte[] data, int align) throws Exception {
        CRC32 crc = new CRC32();
        crc.update(data);
        ZipEntry e = new ZipEntry(name);
        e.setMethod(ZipEntry.STORED);
        e.setSize(data.length);
        e.setCompressedSize(data.length);
        e.setCrc(crc.getValue());
        byte[] nameBytes = name.getBytes(StandardCharsets.UTF_8);
        long dataOffset = counter.count + 30L + nameBytes.length;
        int rem = (int) (dataOffset % align);
        if (rem != 0) {
            e.setExtra(new byte[align - rem]);
        }
        zos.putNextEntry(e);
        zos.write(data);
        zos.closeEntry();
    }

    private static byte[] readAll(InputStream is) throws Exception {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        byte[] buf = new byte[32768];
        int r;
        while ((r = is.read(buf)) > 0) baos.write(buf, 0, r);
        return baos.toByteArray();
    }

    private static byte[] readFile(File f) throws Exception {
        try (FileInputStream fis = new FileInputStream(f)) {
            return readAll(fis);
        }
    }

    // ---------- Self-contained APK Signature Scheme v2 Signer ----------
    private static void loadOrCreateSigningKey(Context ctx, PrivateKey[] outPriv, byte[][] outCert) throws Exception {
        File keyFile = new File(ctx.getFilesDir(), "tinydroid32_key.pk8");
        File certFile = new File(ctx.getFilesDir(), "tinydroid32_cert.der");
        if (keyFile.exists() && certFile.exists()) {
            try {
                byte[] privBytes = readFile(keyFile);
                byte[] certBytes = readFile(certFile);
                PrivateKey priv = KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(privBytes));
                outPriv[0] = priv;
                outCert[0] = certBytes;
                return;
            } catch (Exception ignored) {
                // Regenerate if corrupted
            }
        }
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();
        byte[] certDer = buildSelfSignedX509(kp);
        byte[] privDer = kp.getPrivate().getEncoded();
        try (FileOutputStream fos = new FileOutputStream(keyFile)) { fos.write(privDer); }
        try (FileOutputStream fos = new FileOutputStream(certFile)) { fos.write(certDer); }
        outPriv[0] = kp.getPrivate();
        outCert[0] = certDer;
    }

    private static void signApkV2(Context ctx, File inApk, File outApk) throws Exception {
        try (RandomAccessFile raf = new RandomAccessFile(inApk, "r")) {
            long len = raf.length();
            if (len > Integer.MAX_VALUE - 1024) throw new IllegalStateException("APK too large");
            // Locate EOCD
            int tailLen = (int) Math.min(len, 65536 + 22);
            byte[] tail = new byte[tailLen];
            raf.seek(len - tailLen);
            raf.readFully(tail);
            int eocdRel = -1;
            for (int i = tailLen - 22; i >= 0; i--) {
                if (tail[i] == 0x50 && tail[i + 1] == 0x4b && tail[i + 2] == 0x05 && tail[i + 3] == 0x06) {
                    eocdRel = i;
                    break;
                }
            }
            if (eocdRel < 0) throw new IllegalStateException("Invalid ZIP: EOCD not found");
            byte[] eocd = Arrays.copyOfRange(tail, eocdRel, tailLen);
            long cdSize = ByteBuffer.wrap(eocd, 12, 4).order(ByteOrder.LITTLE_ENDIAN).getInt() & 0xFFFFFFFFL;
            long cdOffset = ByteBuffer.wrap(eocd, 16, 4).order(ByteOrder.LITTLE_ENDIAN).getInt() & 0xFFFFFFFFL;

            byte[] cdBytes = new byte[(int) cdSize];
            raf.seek(cdOffset);
            raf.readFully(cdBytes);

            // Load persistent RSA-2048 key + X.509 cert (so bridged APK updates keep the same signature)
            PrivateKey[] privOut = new PrivateKey[1];
            byte[][] certOut = new byte[1][];
            loadOrCreateSigningKey(ctx, privOut, certOut);

            // Compute v2 content digest (1 MB chunks over [0..cdOffset), cdBytes, eocd)
            byte[] topDigest = computeV2Digest(raf, cdOffset, cdBytes, eocd);
            byte[] signerBlock = buildV2SignerBlock(privOut[0], certOut[0], topDigest);
            byte[] apkSigBlock = buildApkSigningBlock(0x7109871a, signerBlock);

            // Update EOCD cdOffset to cdOffset + apkSigBlock.length
            byte[] newEocd = eocd.clone();
            ByteBuffer.wrap(newEocd, 16, 4).order(ByteOrder.LITTLE_ENDIAN)
                    .putInt((int) (cdOffset + apkSigBlock.length));

            try (FileOutputStream fos = new FileOutputStream(outApk)) {
                raf.seek(0);
                byte[] copyBuf = new byte[65536];
                long rem = cdOffset;
                while (rem > 0) {
                    int n = raf.read(copyBuf, 0, (int) Math.min(copyBuf.length, rem));
                    fos.write(copyBuf, 0, n);
                    rem -= n;
                }
                fos.write(apkSigBlock);
                fos.write(cdBytes);
                fos.write(newEocd);
            }
        }
    }

    private static byte[] computeV2Digest(RandomAccessFile raf, long contentsLen, byte[] cd, byte[] eocd) throws Exception {
        List<byte[]> chunkDigests = new ArrayList<>();
        MessageDigest md = MessageDigest.getInstance("SHA-256");

        // Section 1: contents [0..contentsLen)
        raf.seek(0);
        byte[] chunk = new byte[1024 * 1024];
        long rem = contentsLen;
        while (rem > 0) {
            int n = (int) Math.min(chunk.length, rem);
            raf.readFully(chunk, 0, n);
            chunkDigests.add(hashChunk(md, chunk, 0, n));
            rem -= n;
        }
        // Section 2: central directory
        for (int off = 0; off < cd.length; off += 1024 * 1024) {
            int n = Math.min(1024 * 1024, cd.length - off);
            chunkDigests.add(hashChunk(md, cd, off, n));
        }
        // Section 3: EOCD (already has cdOffset = contentsLen)
        chunkDigests.add(hashChunk(md, eocd, 0, eocd.length));

        md.reset();
        md.update((byte) 0x5a);
        byte[] cnt = new byte[4];
        ByteBuffer.wrap(cnt).order(ByteOrder.LITTLE_ENDIAN).putInt(chunkDigests.size());
        md.update(cnt);
        for (byte[] d : chunkDigests) md.update(d);
        return md.digest();
    }

    private static byte[] hashChunk(MessageDigest md, byte[] data, int off, int len) {
        md.reset();
        md.update((byte) 0xa5);
        byte[] sz = new byte[4];
        ByteBuffer.wrap(sz).order(ByteOrder.LITTLE_ENDIAN).putInt(len);
        md.update(sz);
        md.update(data, off, len);
        return md.digest();
    }

    private static byte[] lenPrefix(byte[] b) {
        ByteBuffer bb = ByteBuffer.allocate(4 + b.length).order(ByteOrder.LITTLE_ENDIAN);
        bb.putInt(b.length);
        bb.put(b);
        return bb.array();
    }

    private static byte[] buildV2SignerBlock(PrivateKey priv, byte[] certDer, byte[] sha256Digest) throws Exception {
        int algId = 0x0103; // RSASSA-PKCS1-v1_5 SHA-256
        ByteBuffer digEntry = ByteBuffer.allocate(8 + sha256Digest.length).order(ByteOrder.LITTLE_ENDIAN);
        digEntry.putInt(algId);
        digEntry.putInt(sha256Digest.length);
        digEntry.put(sha256Digest);
        byte[] digests = lenPrefix(lenPrefix(digEntry.array()));
        byte[] certs = lenPrefix(lenPrefix(certDer));
        byte[] attrs = lenPrefix(new byte[0]);
        byte[] fourByteZero = new byte[4];

        ByteArrayOutputStream sdOut = new ByteArrayOutputStream();
        sdOut.write(digests);
        sdOut.write(certs);
        sdOut.write(attrs);
        sdOut.write(fourByteZero);
        byte[] signedData = sdOut.toByteArray();

        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(priv);
        sig.update(signedData);
        byte[] sigBytes = sig.sign();

        ByteBuffer sigEntry = ByteBuffer.allocate(8 + sigBytes.length).order(ByteOrder.LITTLE_ENDIAN);
        sigEntry.putInt(algId);
        sigEntry.putInt(sigBytes.length);
        sigEntry.put(sigBytes);
        byte[] signatures = lenPrefix(lenPrefix(sigEntry.array()));
        byte[] pubKey = CertificateFactory.getInstance("X.509")
                .generateCertificate(new java.io.ByteArrayInputStream(certDer))
                .getPublicKey().getEncoded();

        ByteArrayOutputStream signer = new ByteArrayOutputStream();
        signer.write(lenPrefix(signedData));
        signer.write(signatures);
        signer.write(lenPrefix(pubKey));
        return lenPrefix(lenPrefix(signer.toByteArray()));
    }

    private static byte[] buildApkSigningBlock(int id, byte[] value) throws Exception {
        long pairSize = 4L + value.length;
        long totalMinus8 = (8L + pairSize) + 8L + 16L;
        ByteBuffer bb = ByteBuffer.allocate((int) (8 + totalMinus8)).order(ByteOrder.LITTLE_ENDIAN);
        bb.putLong(totalMinus8);
        bb.putLong(pairSize);
        bb.putInt(id);
        bb.put(value);
        bb.putLong(totalMinus8);
        bb.put("APK Sig Block 42".getBytes(StandardCharsets.US_ASCII));
        return bb.array();
    }

    private static byte[] buildSelfSignedX509(KeyPair kp) throws Exception {
        byte[] spki = kp.getPublic().getEncoded();
        byte[] serial = derInt(BigInteger.valueOf(System.currentTimeMillis() & 0x7FFFFFFFL));
        byte[] sigAlg = derSeq(new byte[][]{
                derOid(new int[]{1, 2, 840, 113549, 1, 1, 11}),
                new byte[]{0x05, 0x00}
        });
        byte[] cn = derSet(derSeq(new byte[][]{
                derOid(new int[]{2, 5, 4, 3}),
                derUtf8("TinyDroid32")
        }));
        byte[] name = derSeq(new byte[][]{cn});
        byte[] validity = derSeq(new byte[][]{
                derUtcTime("240101000000Z"),
                derUtcTime("490101000000Z")
        });
        byte[] tbs = derSeq(new byte[][]{
                derTag(0xA0, derInt(BigInteger.valueOf(2))),
                serial, sigAlg, name, validity, name, spki
        });
        Signature s = Signature.getInstance("SHA256withRSA");
        s.initSign(kp.getPrivate());
        s.update(tbs);
        byte[] sigBits = derBitString(s.sign());
        return derSeq(new byte[][]{tbs, sigAlg, sigBits});
    }

    private static byte[] derTag(int tag, byte[] content) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(tag);
        int len = content.length;
        if (len < 128) {
            out.write(len);
        } else if (len < 256) {
            out.write(0x81); out.write(len);
        } else {
            out.write(0x82); out.write((len >> 8) & 0xFF); out.write(len & 0xFF);
        }
        out.write(content, 0, content.length);
        return out.toByteArray();
    }
    private static byte[] derSeq(byte[][] items) {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        for (byte[] it : items) b.write(it, 0, it.length);
        return derTag(0x30, b.toByteArray());
    }
    private static byte[] derSet(byte[] item) { return derTag(0x31, item); }
    private static byte[] derInt(BigInteger v) { return derTag(0x02, v.toByteArray()); }
    private static byte[] derUtf8(String s) { return derTag(0x0C, s.getBytes(StandardCharsets.UTF_8)); }
    private static byte[] derUtcTime(String s) { return derTag(0x17, s.getBytes(StandardCharsets.US_ASCII)); }
    private static byte[] derBitString(byte[] b) {
        byte[] v = new byte[b.length + 1];
        System.arraycopy(b, 0, v, 1, b.length);
        return derTag(0x03, v);
    }
    private static byte[] derOid(int[] oid) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(oid[0] * 40 + oid[1]);
        for (int i = 2; i < oid.length; i++) {
            int v = oid[i];
            if (v < 128) out.write(v);
            else {
                byte[] tmp = new byte[5]; int k = 0;
                tmp[k++] = (byte) (v & 0x7F);
                while ((v >>= 7) > 0) tmp[k++] = (byte) ((v & 0x7F) | 0x80);
                for (int j = k - 1; j >= 0; j--) out.write(tmp[j]);
            }
        }
        return derTag(0x06, out.toByteArray());
    }

    private static int readU16LE(byte[] b, int off) {
        return (b[off] & 0xFF) | ((b[off + 1] & 0xFF) << 8);
    }

    private static int readU32LE(byte[] b, int off) {
        return (b[off] & 0xFF)
                | ((b[off + 1] & 0xFF) << 8)
                | ((b[off + 2] & 0xFF) << 16)
                | ((b[off + 3] & 0xFF) << 24);
    }

    private static int[] readUleb128(byte[] b, int off) {
        int res = 0, shift = 0;
        while (off < b.length) {
            int v = b[off++] & 0xFF;
            res |= (v & 0x7F) << shift;
            if ((v & 0x80) == 0) break;
            shift += 7;
        }
        return new int[]{res, off};
    }

    private static int dalvikInsnWidth(byte[] dex, int insnByteOff) {
        int w0 = readU16LE(dex, insnByteOff);
        int op = w0 & 0xFF;
        if (op == 0x00) {
            if (w0 == 0x0100) {
                int size = readU16LE(dex, insnByteOff + 2);
                return size * 2 + 4;
            }
            if (w0 == 0x0200) {
                int size = readU16LE(dex, insnByteOff + 2);
                return size * 4 + 2;
            }
            if (w0 == 0x0300) {
                int elemWidth = readU16LE(dex, insnByteOff + 2);
                int size = readU32LE(dex, insnByteOff + 4);
                return (elemWidth * size + 1) / 2 + 4;
            }
            return 1;
        }
        if (op == 0x18) return 5;
        if ((op == 0x03 || op == 0x06 || op == 0x09 || op == 0x14 || op == 0x17 || op == 0x1b
                || (op >= 0x24 && op <= 0x26) || (op >= 0x2a && op <= 0x2c)
                || (op >= 0x6e && op <= 0x72) || (op >= 0x74 && op <= 0x78))) {
            return 3;
        }
        if ((op == 0x02 || op == 0x05 || op == 0x08 || op == 0x13 || op == 0x15 || op == 0x16
                || op == 0x19 || op == 0x1a || op == 0x1c || op == 0x1f || op == 0x20
                || op == 0x22 || op == 0x23 || op == 0x29
                || (op >= 0x2d && op <= 0x6d)
                || (op >= 0x90 && op <= 0xaf)
                || (op >= 0xd0 && op <= 0xe2))) {
            return 2;
        }
        return 1;
    }

    /**
     * Neutralizes Java-side /proc/cpuinfo VFP/NEON feature checks (e.g. Unity 3.x/4.x
     * com.unity3d.player.b) that fail on ARM64 Linux because /proc/cpuinfo reports
     * "fp asimd" instead of "vfp vfpv3 neon".
     */
    private static byte[] patchDexCpuFeatures(byte[] dex) {
        if (dex.length < 112 || dex[0] != 'd' || dex[1] != 'e' || dex[2] != 'x' || dex[3] != '\n') {
            return dex;
        }
        int strCnt = readU32LE(dex, 56);
        int strOff = readU32LE(dex, 60);
        int typeCnt = readU32LE(dex, 64);
        int typeOff = readU32LE(dex, 68);
        int methCnt = readU32LE(dex, 88);
        int methOff = readU32LE(dex, 92);
        int clsCnt = readU32LE(dex, 96);
        int clsOff = readU32LE(dex, 100);

        int idxCpuInfo = -1;
        int idxContains = -1;
        int idxStringTypeStr = -1;
        Set<Integer> featStrIdx = new HashSet<>();

        for (int i = 0; i < strCnt; i++) {
            int off = readU32LE(dex, strOff + i * 4);
            int[] u = readUleb128(dex, off);
            int p = u[1];
            int end = p;
            while (end < dex.length && dex[end] != 0) end++;
            int len = end - p;
            if (len < 3 || len > 24) continue;
            String s = new String(dex, p, len, StandardCharsets.UTF_8);
            if ("/proc/cpuinfo".equals(s)) idxCpuInfo = i;
            else if ("contains".equals(s)) idxContains = i;
            else if ("Ljava/lang/String;".equals(s)) idxStringTypeStr = i;
            else if ("vfpv3".equals(s) || "neon".equals(s) || "vfp".equals(s)) featStrIdx.add(i);
        }

        if (idxCpuInfo < 0 || idxContains < 0 || idxStringTypeStr < 0 || featStrIdx.isEmpty()) {
            return dex;
        }

        int stringTypeIdx = -1;
        for (int i = 0; i < typeCnt; i++) {
            if (readU32LE(dex, typeOff + i * 4) == idxStringTypeStr) {
                stringTypeIdx = i;
                break;
            }
        }
        if (stringTypeIdx < 0) return dex;

        Set<Integer> stringContainsMethIds = new HashSet<>();
        for (int i = 0; i < methCnt; i++) {
            int off = methOff + i * 8;
            int cIdx = readU16LE(dex, off);
            int nIdx = readU32LE(dex, off + 4);
            if (cIdx == stringTypeIdx && nIdx == idxContains) {
                stringContainsMethIds.add(i);
            }
        }
        if (stringContainsMethIds.isEmpty()) return dex;

        int patched = 0;
        for (int i = 0; i < clsCnt; i++) {
            int cdOff = readU32LE(dex, clsOff + i * 32 + 24);
            if (cdOff == 0) continue;
            int off = cdOff;
            int[] u;
            u = readUleb128(dex, off); int sf = u[0]; off = u[1];
            u = readUleb128(dex, off); int inf = u[0]; off = u[1];
            u = readUleb128(dex, off); int dm = u[0]; off = u[1];
            u = readUleb128(dex, off); int vm = u[0]; off = u[1];
            for (int f = 0; f < sf + inf; f++) {
                off = readUleb128(dex, off)[1];
                off = readUleb128(dex, off)[1];
            }
            for (int m = 0; m < dm + vm; m++) {
                off = readUleb128(dex, off)[1];
                off = readUleb128(dex, off)[1];
                u = readUleb128(dex, off); int codeOff = u[0]; off = u[1];
                if (codeOff == 0) continue;
                int insnsSize = readU32LE(dex, codeOff + 12);
                int insnsBase = codeOff + 16;

                boolean hasCpuInfo = false;
                int pc = 0;
                while (pc < insnsSize) {
                    int w0 = readU16LE(dex, insnsBase + pc * 2);
                    int op = w0 & 0xFF;
                    int w = dalvikInsnWidth(dex, insnsBase + pc * 2);
                    if (op == 0x1a && pc + 1 < insnsSize && readU16LE(dex, insnsBase + (pc + 1) * 2) == idxCpuInfo) {
                        hasCpuInfo = true;
                        break;
                    }
                    pc += Math.max(1, w);
                }
                if (!hasCpuInfo) continue;

                pc = 0;
                while (pc < insnsSize) {
                    int w = Math.max(1, dalvikInsnWidth(dex, insnsBase + pc * 2));
                    if (pc + 8 <= insnsSize) {
                        int op0 = dex[insnsBase + pc * 2] & 0xFF;
                        int strIdx = readU16LE(dex, insnsBase + (pc + 1) * 2);
                        int op2 = dex[insnsBase + (pc + 2) * 2] & 0xFF;
                        int methIdx = readU16LE(dex, insnsBase + (pc + 3) * 2);
                        int w5 = readU16LE(dex, insnsBase + (pc + 5) * 2);
                        int op5 = w5 & 0xFF;
                        int vR = w5 >> 8;
                        int w6 = readU16LE(dex, insnsBase + (pc + 6) * 2);
                        int op6 = w6 & 0xFF;
                        short rel = (short) readU16LE(dex, insnsBase + (pc + 7) * 2);
                        if (op0 == 0x1a && featStrIdx.contains(strIdx)
                                && op2 == 0x6e && stringContainsMethIds.contains(methIdx)
                                && op5 == 0x0a
                                && op6 == 0x38 && ((w6 >> 8) & 0xFF) == vR && rel > 0) {
                            int patchOff = insnsBase + (pc + 6) * 2;
                            dex[patchOff] = 0;
                            dex[patchOff + 1] = 0;
                            dex[patchOff + 2] = 0;
                            dex[patchOff + 3] = 0;
                            patched++;
                        }
                    }
                    pc += w;
                }
            }
        }

        if (patched > 0) {
            try {
                MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
                sha1.update(dex, 32, dex.length - 32);
                byte[] digest = sha1.digest();
                System.arraycopy(digest, 0, dex, 12, 20);
                Adler32 adler = new Adler32();
                adler.update(dex, 12, dex.length - 12);
                long sum = adler.getValue();
                dex[8] = (byte) (sum & 0xFF);
                dex[9] = (byte) ((sum >> 8) & 0xFF);
                dex[10] = (byte) ((sum >> 16) & 0xFF);
                dex[11] = (byte) ((sum >> 24) & 0xFF);
            } catch (Exception ignored) {
            }
        }
        return dex;
    }
}
