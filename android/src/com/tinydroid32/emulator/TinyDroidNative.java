package com.tinydroid32.emulator;

public final class TinyDroidNative {
    static {
        System.loadLibrary("tinydroid32");
    }

    public static native String runSelfTest();
}
