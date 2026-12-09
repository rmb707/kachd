package com.kachd.app.rust

object KachdNative {
    init { System.loadLibrary("kachd_ffi") }
    external fun nativeCall(input: ByteArray): ByteArray
    external fun nativeVersion(): Int
}
