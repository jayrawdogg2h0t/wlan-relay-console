package com.wlanrelay.usb

import android.app.Activity
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbManager
import android.os.Build
import android.app.PendingIntent
import androidx.core.content.ContextCompat

class UsbCaptureController(
    private val activity: Activity,
    private val onStatus: (String) -> Unit
) {
    private val manager = activity.getSystemService(Context.USB_SERVICE) as UsbManager
    private var pendingDevice: UsbDevice? = null
    private var pendingChannel = 6
    private var pendingWidth = UsbWifiBridge.WIDTH_20
    private var pendingPrefix = ""
    private var registered = false

    private val permissionRequestCode = 0x5555
    private val permissionAction = "${activity.packageName}.USB_PERMISSION"

    private val receiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (intent.action != permissionAction) return
            val device = pendingDevice ?: return
            pendingDevice = null
            if (intent.getBooleanExtra(UsbManager.EXTRA_PERMISSION_GRANTED, false)) {
                try {
                    UsbWifiBridge.open(activity.applicationContext, manager, device)
                    val binary = "${activity.applicationInfo.nativeLibraryDir}/libairodump-ng.so"
                    val arguments = arrayOf(
                        "-r", "-", "-T", "--ignore-negative-one",
                        "--write", pendingPrefix
                    )
                    UsbWifiBridge.start(binary, arguments, pendingChannel, pendingWidth)
                    onStatus("Local USB capture running on channel $pendingChannel")
                } catch (error: Throwable) {
                    UsbWifiBridge.close()
                    onStatus("USB capture failed: ${error.message ?: error.javaClass.simpleName}")
                }
            } else {
                onStatus("USB permission denied")
            }
        }
    }

    fun register() {
        if (registered) return
        val flags = if (Build.VERSION.SDK_INT >= 33) {
            ContextCompat.RECEIVER_NOT_EXPORTED
        } else {
            0
        }
        ContextCompat.registerReceiver(
            activity,
            receiver,
            IntentFilter(permissionAction),
            flags
        )
        registered = true
    }

    fun unregister() {
        if (!registered) return
        activity.unregisterReceiver(receiver)
        registered = false
    }

    fun start(channel: Int, width: Int, prefix: String) {
        if (UsbWifiBridge.isOpen) {
            onStatus("USB capture already running")
            return
        }
        val device = manager.deviceList.values.firstOrNull()
        if (device == null) {
            onStatus("No USB adapter attached")
            return
        }
        pendingDevice = device
        pendingChannel = channel
        pendingWidth = width
        pendingPrefix = prefix
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        } else {
            PendingIntent.FLAG_UPDATE_CURRENT
        }
        val intent = PendingIntent.getBroadcast(activity, permissionRequestCode, Intent(permissionAction), flags)
        manager.requestPermission(device, intent)
        onStatus("Waiting for USB permission...")
    }

    fun stop() {
        UsbWifiBridge.stop()
        UsbWifiBridge.close()
        onStatus("Local USB capture stopped")
    }

    fun isRunning(): Boolean = UsbWifiBridge.isOpen
}
