package com.tinydroid32.emulator;

import android.app.Activity;
import android.content.Intent;
import android.database.Cursor;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.provider.OpenableColumns;
import android.provider.Settings;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.WindowInsets;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

public class MainActivity extends Activity {

    private static final int REQ_PICK_APK = 1001;

    private LinearLayout apkListLayout;
    private TextView statusView;
    private ProgressBar progressBar;
    private TextView logView;
    private Button btnGrantStorage;
    private volatile boolean busy = false;
    private boolean lastStorageGranted = false;
    private final AtomicInteger scanGeneration = new AtomicInteger(0);

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(Color.parseColor("#0D1117"));
        final int pad = dp(16);
        root.setPadding(pad, dp(40), pad, pad);
        root.setOnApplyWindowInsetsListener((v, insets) -> {
            int top = insets.getSystemWindowInsetTop();
            int bottom = insets.getSystemWindowInsetBottom();
            if (Build.VERSION.SDK_INT >= 30) {
                android.graphics.Insets sys = insets.getInsets(WindowInsets.Type.systemBars());
                top = sys.top;
                bottom = sys.bottom;
            }
            v.setPadding(pad, top + pad, pad, bottom + pad);
            return insets;
        });

        // Header
        TextView title = new TextView(this);
        title.setText("TinyDroid32");
        title.setTextColor(Color.parseColor("#58A6FF"));
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 24);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        root.addView(title);

        TextView subtitle = new TextView(this);
        subtitle.setText("ARM32-on-ARM64 Dynarmic Emulator & APK Bridge");
        subtitle.setTextColor(Color.parseColor("#8B949E"));
        subtitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        root.addView(subtitle);

        // Top action buttons
        LinearLayout actions = new LinearLayout(this);
        actions.setOrientation(LinearLayout.HORIZONTAL);
        actions.setPadding(0, dp(12), 0, dp(8));

        Button btnScan = makeButton("Scan APKs", "#238636");
        btnScan.setOnClickListener(v -> scanApks());
        LinearLayout.LayoutParams lp1 = new LinearLayout.LayoutParams(0, dp(42), 1f);
        lp1.rightMargin = dp(6);
        actions.addView(btnScan, lp1);

        Button btnPick = makeButton("Pick APK", "#8957E5");
        btnPick.setOnClickListener(v -> pickApk());
        LinearLayout.LayoutParams lpPick = new LinearLayout.LayoutParams(0, dp(42), 1f);
        lpPick.rightMargin = dp(6);
        actions.addView(btnPick, lpPick);

        Button btnTest = makeButton("JIT Self-Test", "#1F6FEB");
        btnTest.setOnClickListener(v -> runSelfTest());
        LinearLayout.LayoutParams lp2 = new LinearLayout.LayoutParams(0, dp(42), 1f);
        actions.addView(btnTest, lp2);
        root.addView(actions);

        btnGrantStorage = makeButton("Grant All Files Access (for Auto-Scan)", "#9E6A03");
        btnGrantStorage.setOnClickListener(v -> requestAllFilesAccess());
        LinearLayout.LayoutParams lpGrant = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(38));
        lpGrant.bottomMargin = dp(8);
        root.addView(btnGrantStorage, lpGrant);

        // Progress & Status
        statusView = new TextView(this);
        statusView.setText("Ready. Scanning Downloads & Documents...");
        statusView.setTextColor(Color.parseColor("#C9D1D9"));
        statusView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        root.addView(statusView);

        progressBar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        progressBar.setMax(100);
        progressBar.setProgress(0);
        progressBar.setVisibility(View.GONE);
        root.addView(progressBar);

        // Scrollable APK list + log
        ScrollView scroll = new ScrollView(this);
        LinearLayout.LayoutParams slp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, 0, 1f);
        slp.topMargin = dp(10);
        root.addView(scroll, slp);

        LinearLayout inner = new LinearLayout(this);
        inner.setOrientation(LinearLayout.VERTICAL);
        scroll.addView(inner);

        apkListLayout = new LinearLayout(this);
        apkListLayout.setOrientation(LinearLayout.VERTICAL);
        inner.addView(apkListLayout);

        logView = new TextView(this);
        logView.setText("Running native core self-test...");
        logView.setTextColor(Color.parseColor("#7EE787"));
        logView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        logView.setTypeface(Typeface.MONOSPACE);
        logView.setPadding(dp(10), dp(10), dp(10), dp(10));
        GradientDrawable logBg = new GradientDrawable();
        logBg.setColor(Color.parseColor("#161B22"));
        logBg.setCornerRadius(dp(8));
        logView.setBackground(logBg);
        LinearLayout.LayoutParams llp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        llp.topMargin = dp(12);
        inner.addView(logView, llp);

        setContentView(root);

        lastStorageGranted = hasAllFilesAccess();
        updateStorageBanner();
        runSelfTest();
        scanApks();
    }

    @Override
    protected void onResume() {
        super.onResume();
        boolean granted = hasAllFilesAccess();
        updateStorageBanner();
        if (granted && !lastStorageGranted) {
            scanApks();
        }
        lastStorageGranted = granted;
    }

    private boolean hasAllFilesAccess() {
        return Build.VERSION.SDK_INT < 30 || Environment.isExternalStorageManager();
    }

    private void updateStorageBanner() {
        if (btnGrantStorage != null) {
            btnGrantStorage.setVisibility(hasAllFilesAccess() ? View.GONE : View.VISIBLE);
        }
    }

    private void requestAllFilesAccess() {
        if (Build.VERSION.SDK_INT >= 30 && !Environment.isExternalStorageManager()) {
            try {
                Intent i = new Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
                        Uri.parse("package:" + getPackageName()));
                startActivity(i);
            } catch (Exception e) {
                statusView.setText("Open Settings > Apps > TinyDroid32 > Files access.");
            }
        }
    }

    private void runSelfTest() {
        logView.setText("Running native core self-test...");
        new Thread(() -> {
            String msg;
            try {
                msg = "=== Native Core Self-Test ===\n" + TinyDroidNative.runSelfTest();
            } catch (Throwable t) {
                msg = "Self-test error: " + t;
            }
            final String out = msg;
            runOnUiThread(() -> logView.setText(out));
        }).start();
    }

    private void pickApk() {
        if (busy) return;
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        intent.putExtra(Intent.EXTRA_MIME_TYPES, new String[]{
                "application/vnd.android.package-archive", "application/octet-stream"
        });
        startActivityForResult(intent, REQ_PICK_APK);
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_PICK_APK && resultCode == RESULT_OK && data != null && data.getData() != null) {
            handlePickedUri(data.getData());
        }
    }

    private void handlePickedUri(Uri uri) {
        if (busy) return;
        busy = true;
        progressBar.setVisibility(View.VISIBLE);
        progressBar.setProgress(0);
        statusView.setText("Copying selected APK...");

        new Thread(() -> {
            try {
                String name = queryDisplayName(uri);
                if (!name.toLowerCase().endsWith(".apk")) name = name + ".apk";
                File inputDir = getExternalFilesDir("input");
                if (inputDir != null) inputDir.mkdirs();
                File localSrc = new File(inputDir, name);
                try (InputStream is = getContentResolver().openInputStream(uri);
                     FileOutputStream fos = new FileOutputStream(localSrc)) {
                    byte[] buf = new byte[65536];
                    int r;
                    while ((r = is.read(buf)) > 0) fos.write(buf, 0, r);
                }
                ApkInfo info = inspectApk(localSrc);
                if (info.armeabiV7aLibs == 0 && info.armeabiLibs == 0) {
                    throw new IllegalStateException("Selected APK has no 32-bit ARM libraries (armeabi-v7a/armeabi).");
                }
                if (info.arm64Libs > 0) {
                    throw new IllegalStateException("Selected APK already supports 64-bit (arm64-v8a: " + info.arm64Libs + " libs). Install it directly.");
                }
                String base = name.replaceFirst("\\.apk$", "");
                File outDir = getExternalFilesDir("bridged");
                if (outDir != null) outDir.mkdirs();
                File outApk = new File(outDir, base + "-TinyDroid32.apk");

                ApkBridgeBuilder.bridgeApk(this, localSrc, outApk, (pct, msg) ->
                        runOnUiThread(() -> {
                            progressBar.setProgress(pct);
                            statusView.setText(msg);
                        }));
                runOnUiThread(() -> {
                    busy = false;
                    statusView.setText("Built: " + outApk.getAbsolutePath());
                    installApk(outApk);
                });
            } catch (Throwable t) {
                runOnUiThread(() -> {
                    busy = false;
                    progressBar.setVisibility(View.GONE);
                    statusView.setText("Error: " + t.getMessage());
                    logView.append("\nERROR: " + t);
                });
            }
        }).start();
    }

    private String queryDisplayName(Uri uri) {
        String fallback = "picked.apk";
        try (Cursor c = getContentResolver().query(uri, new String[]{OpenableColumns.DISPLAY_NAME}, null, null, null)) {
            if (c != null && c.moveToFirst()) {
                String n = c.getString(0);
                if (n != null && !n.isEmpty()) return n;
            }
        } catch (Exception ignored) {}
        return fallback;
    }

    private static final class ApkEntry {
        final File file;
        final ApkInfo info;

        ApkEntry(File file, ApkInfo info) {
            this.file = file;
            this.info = info;
        }
    }

    private void scanApks() {
        final int gen = scanGeneration.incrementAndGet();
        apkListLayout.removeAllViews();
        statusView.setText("Scanning Downloads & Documents...");

        new Thread(() -> {
            List<File> found = new ArrayList<>();
            Set<String> seen = new HashSet<>();

            File downloads = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS);
            File documents = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOCUMENTS);
            collectApksRecursive(downloads, 0, 3, found, seen);
            collectApksRecursive(documents, 0, 2, found, seen);

            found.sort((a, b) -> a.getName().compareToIgnoreCase(b.getName()));

            List<ApkEntry> entries = new ArrayList<>();
            for (File apk : found) {
                if (scanGeneration.get() != gen) return;
                ApkInfo info = inspectApk(apk);
                if ((info.armeabiV7aLibs > 0 || info.armeabiLibs > 0) && info.arm64Libs == 0) {
                    entries.add(new ApkEntry(apk, info));
                }
            }

            runOnUiThread(() -> {
                if (scanGeneration.get() != gen) return;
                apkListLayout.removeAllViews();
                for (ApkEntry e : entries) {
                    apkListLayout.addView(makeApkCard(e.file, e.info));
                }
                if (entries.isEmpty()) {
                    TextView tv = new TextView(this);
                    tv.setText("No 32-bit-only APKs found in Downloads/Documents.\nTap 'Pick APK' to select any 32-bit APK, or grant All Files Access.");
                    tv.setTextColor(Color.parseColor("#8B949E"));
                    apkListLayout.addView(tv);
                    statusView.setText("Scan complete: 0 32-bit-only APKs found.");
                } else {
                    statusView.setText("Found " + entries.size() + " 32-bit-only APK(s).");
                }
            });
        }).start();
    }

    private void collectApksRecursive(File dir, int depth, int maxDepth, List<File> out, Set<String> seen) {
        if (dir == null || !dir.isDirectory() || depth > maxDepth) return;
        File[] children = dir.listFiles();
        if (children == null) return;
        for (File f : children) {
            String name = f.getName();
            if (name.startsWith(".")) continue;
            if (f.isDirectory()) {
                collectApksRecursive(f, depth + 1, maxDepth, out, seen);
            } else if (name.toLowerCase().endsWith(".apk")
                    && !name.equals("TinyDroid32.apk")
                    && !name.endsWith("-TinyDroid32.apk")) {
                String key = f.getAbsolutePath();
                if (seen.add(key)) out.add(f);
            }
        }
    }

    private static class ApkInfo {
        int armeabiV7aLibs = 0;
        int armeabiLibs = 0;
        int arm64Libs = 0;
    }

    private ApkInfo inspectApk(File apk) {
        ApkInfo info = new ApkInfo();
        try (ZipFile zf = new ZipFile(apk)) {
            Enumeration<? extends ZipEntry> en = zf.entries();
            while (en.hasMoreElements()) {
                String n = en.nextElement().getName();
                if (n.startsWith("lib/armeabi-v7a/") && n.endsWith(".so")) info.armeabiV7aLibs++;
                else if (n.startsWith("lib/armeabi/") && n.endsWith(".so")) info.armeabiLibs++;
                else if (n.startsWith("lib/arm64-v8a/") && n.endsWith(".so")) info.arm64Libs++;
            }
        } catch (Exception ignored) {}
        return info;
    }

    private View makeApkCard(File apk, ApkInfo info) {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(Color.parseColor("#161B22"));
        bg.setCornerRadius(dp(10));
        bg.setStroke(dp(1), Color.parseColor("#30363D"));
        card.setBackground(bg);
        card.setPadding(dp(12), dp(12), dp(12), dp(12));
        LinearLayout.LayoutParams clp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        clp.bottomMargin = dp(10);
        card.setLayoutParams(clp);

        TextView name = new TextView(this);
        name.setText(apk.getName());
        name.setTextColor(Color.WHITE);
        name.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        name.setTypeface(Typeface.DEFAULT_BOLD);
        card.addView(name);

        TextView meta = new TextView(this);
        double mb = apk.length() / (1024.0 * 1024.0);
        String abiLabel = (info.armeabiV7aLibs > 0)
                ? ("armeabi-v7a: " + info.armeabiV7aLibs)
                : ("armeabi: " + info.armeabiLibs);
        String parentName = (apk.getParentFile() != null) ? apk.getParentFile().getName() : "";
        meta.setText(String.format("%.1f MB  |  %s  |  32-bit only  |  %s/",
                mb, abiLabel, parentName));
        meta.setTextColor(Color.parseColor("#8B949E"));
        meta.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        meta.setPadding(0, dp(4), 0, dp(10));
        card.addView(meta);

        Button btn = makeButton("Emulate & Install", "#238636");
        btn.setOnClickListener(v -> startBridgeAndInstall(apk));
        card.addView(btn, new LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(40)));
        return card;
    }

    private void startBridgeAndInstall(File srcApk) {
        if (busy) return;
        busy = true;
        progressBar.setVisibility(View.VISIBLE);
        progressBar.setProgress(0);

        String base = srcApk.getName().replaceFirst("\\.apk$", "");
        File targetDir = srcApk.getParentFile();
        if (targetDir == null || !targetDir.canWrite()) {
            targetDir = getExternalFilesDir("bridged");
            if (targetDir != null) targetDir.mkdirs();
        }
        File outApk = new File(targetDir, base + "-TinyDroid32.apk");

        new Thread(() -> {
            try {
                ApkBridgeBuilder.bridgeApk(this, srcApk, outApk, (pct, msg) ->
                        runOnUiThread(() -> {
                            progressBar.setProgress(pct);
                            statusView.setText(msg);
                        }));
                runOnUiThread(() -> {
                    busy = false;
                    statusView.setText("Built: " + outApk.getAbsolutePath());
                    installApk(outApk);
                });
            } catch (Throwable t) {
                runOnUiThread(() -> {
                    busy = false;
                    progressBar.setVisibility(View.GONE);
                    statusView.setText("Error: " + t.getMessage());
                    logView.append("\nERROR: " + t);
                });
            }
        }).start();
    }

    private void installApk(File apk) {
        if (Build.VERSION.SDK_INT >= 26 && !getPackageManager().canRequestPackageInstalls()) {
            statusView.setText("Allow 'Install unknown apps' for TinyDroid32, then tap again. Saved: " + apk.getName());
            try {
                Intent perm = new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                        Uri.parse("package:" + getPackageName()));
                startActivity(perm);
                return;
            } catch (Exception ignored) {}
        }
        Intent intent = new Intent(Intent.ACTION_VIEW);
        intent.setDataAndType(ApkFileProvider.uriForFile(apk), "application/vnd.android.package-archive");
        intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_ACTIVITY_NEW_TASK);
        startActivity(intent);
    }

    private Button makeButton(String text, String colorHex) {
        Button b = new Button(this);
        b.setText(text);
        b.setTextColor(Color.WHITE);
        b.setAllCaps(false);
        b.setGravity(Gravity.CENTER);
        GradientDrawable bg = new GradientDrawable();
        bg.setColor(Color.parseColor(colorHex));
        bg.setCornerRadius(dp(8));
        b.setBackground(bg);
        return b;
    }

    private int dp(int v) {
        return Math.round(v * getResources().getDisplayMetrics().density);
    }
}
