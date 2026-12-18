package com.wlanrelay.console

import android.net.Uri
import org.json.JSONArray
import org.json.JSONObject

data class RelayProfile(
    val host: String,
    val port: Int,
    val user: String,
    val password: String,
    val privateKey: String,
    val keyPassphrase: String,
    val fingerprint: String,
    val iface: String,
    val agentPath: String
)

data class RelayResponse(
    val ok: Boolean,
    val data: JSONObject,
    val error: String,
    val id: String
)

data class CaptureInfo(
    val id: String,
    val path: String,
    val size: Long,
    val running: Boolean,
    val started: String
) {
    companion object {
        fun from(json: JSONObject): CaptureInfo = CaptureInfo(
            id = json.optString("id", "unknown"),
            path = json.optString("path", ""),
            size = json.optLong("size", 0L),
            running = json.optBoolean("running", false),
            started = json.optString("started", "")
        )

        fun list(array: JSONArray?): List<CaptureInfo> {
            if (array == null) return emptyList()
            return (0 until array.length()).map { i -> from(array.optJSONObject(i) ?: JSONObject()) }
        }
    }
}

data class ProcedureArg(
    val key: String,
    val label: String,
    val type: String,
    val default: String,
    val options: List<String>
)

data class Procedure(
    val id: String,
    val label: String,
    val description: String,
    val action: String,
    val args: List<ProcedureArg>,
    val dangerous: Boolean
)

data class UiState(
    val connected: Boolean = false,
    val busy: Boolean = false,
    val status: String = "Not connected",
    val output: String = "",
    val error: String? = null,
    val hostKeyFingerprint: String? = null,
    val captures: List<CaptureInfo> = emptyList(),
    val authorized: Boolean = false
)
