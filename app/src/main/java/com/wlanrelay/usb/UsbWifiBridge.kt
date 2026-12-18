package com.wlanrelay.usb

import android.content.Context
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbManager

object UsbWifiBridge {
    const val WIDTH_20 = 0
    const val WIDTH_40 = 1
    const val WIDTH_80 = 2
    const val WIDTH_10 = 6

    private var sessionId: Long = 0
    private var connection: UsbDeviceConnection? = null

    init {
        System.loadLibrary("wlanusb")
    }

    val isOpen: Boolean get() = sessionId != 0L

    fun open(context: Context, manager: UsbManager, device: UsbDevice) {
        if (sessionId != 0L) return
        val opened = manager.openDevice(device) ?: throw IllegalStateException("USB open failed")
        try {
            sessionId = nativeOpen(opened.fileDescriptor, context.cacheDir.absolutePath)
            connection = opened
        } catch (error: Throwable) {
            opened.close()
            throw error
        }
    }

    fun start(binaryPath: String, arguments: Array<String>, channel: Int, width: Int) {
        if (sessionId == 0L) throw IllegalStateException("USB adapter not open")
        nativeStartCapture(sessionId, binaryPath, arguments, channel, width)
    }

    fun stop() {
        if (sessionId == 0L) return
        nativeStopCapture(sessionId)
    }

    fun close() {
        if (sessionId == 0L) return
        try {
            nativeClose(sessionId)
        } finally {
            sessionId = 0
            connection?.close()
            connection = null
        }
    }

    fun widthFromBand(band: String): Int = when (band.uppercase()) {
        "HT40+", "HT40-", "VHT40" -> WIDTH_40
        "VHT80" -> WIDTH_80
        "10M" -> WIDTH_10
        else -> WIDTH_20
    }

    @JvmStatic
    private external fun nativeOpen(fd: Int, lockDir: String): Long

    @JvmStatic
    private external fun nativeStartCapture(
        sessionId: Long,
        binaryPath: String,
        arguments: Array<String>,
        channel: Int,
        width: Int
    )

    @JvmStatic
    private external fun nativeStopCapture(sessionId: Long)

    @JvmStatic
    private external fun nativeClose(sessionId: Long)
}
