package com.wlanrelay.console

import android.app.Application
import android.content.ContentValues
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest
import java.util.UUID

class RelayViewModel(application: Application) : AndroidViewModel(application) {
    private val _state = MutableStateFlow(UiState())
    val state: StateFlow<UiState> = _state.asStateFlow()

    private val procedureRepo = ProcedureRepo.load(application)
    val procedures: List<Procedure> = procedureRepo.all()

    private var client: RelayClient? = null
    private var currentProfile: RelayProfile? = null

    fun setAuthorized(value: Boolean) {
        _state.update { it.copy(authorized = value) }
    }

    fun connect(profile: RelayProfile) = viewModelScope.launch {
        _state.update { it.copy(busy = true, error = null) }
        val candidate = RelayClient()
        try {
            val fingerprint = candidate.connect(profile, profile.fingerprint)
            client?.close()
            client = candidate
            currentProfile = profile
            val response = candidate.execute("status", mapOf("iface" to profile.iface))
            ensureOk(response)
            _state.update {
                it.copy(
                    busy = false,
                    connected = true,
                    status = "Connected",
                    hostKeyFingerprint = fingerprint,
                    output = "Host key SHA256:\n$fingerprint\n\n${formatStatus(response.data)}",
                    error = null
                )
            }
        } catch (e: Exception) {
            candidate.close()
            _state.update {
                it.copy(
                    busy = false,
                    connected = false,
                    status = "Connection failed",
                    error = e.message ?: "Connection failed",
                    output = e.stackTraceToString().take(4000)
                )
            }
        }
    }

    fun refreshStatus(profile: RelayProfile) = perform("Refreshing dashboard") {
        ensureProfile(profile)
        val response = client().execute("status", mapOf("iface" to profile.iface))
        ensureOk(response)
        formatStatus(response.data)
    }

    fun setMonitor(profile: RelayProfile, enabled: Boolean, channel: Int, band: String) =
        perform("Applying monitor mode") {
            ensureProfile(profile)
            val args = mutableMapOf(
                "iface" to profile.iface,
                "enabled" to enabled.toString(),
                "channel" to channel.toString()
            )
            if (band.isNotBlank()) args["band"] = band
            val response = client().execute("set_monitor", args)
            ensureOk(response)
            pretty(response.data)
        }

    fun listCaptures(profile: RelayProfile) = perform("Listing captures") {
        ensureProfile(profile)
        val response = client().execute("capture_list", mapOf("iface" to profile.iface))
        ensureOk(response)
        val captures = CaptureInfo.list(response.data.optJSONArray("captures"))
        _state.update { it.copy(captures = captures) }
        if (captures.isEmpty()) {
            "No captures on relay"
        } else {
            captures.joinToString("\n") { c ->
                "${c.id}  ${if (c.running) "running" else "stopped"}  ${c.size} bytes  ${c.path}"
            }
        }
    }

    fun runProcedure(
        profile: RelayProfile,
        procedure: Procedure,
        values: Map<String, String>,
        fileUri: Uri?
    ) = perform("Running ${procedure.label}") {
        ensureProfile(profile)
        if (procedure.dangerous && !_state.value.authorized) {
            throw IllegalStateException("Confirm authorization before running ${procedure.label}")
        }

        if (procedure.action == "download_capture") {
            exportCapture(profile, values["id"]?.takeIf { it.isNotBlank() } ?: "latest")
        } else {
            val args = values.toMutableMap()
            args["iface"] = profile.iface
            if (procedure.action == "inject_test") {
                args["authorized"] = "true"
            }

            if (procedure.id == "deploy_binary") {
                val uri = fileUri ?: throw IllegalStateException("Choose a binary to deploy")
                val bytes = readBytes(uri)
                val requestedName = args["name"]?.takeIf { it.isNotBlank() }
                    ?: uri.lastPathSegment
                    ?: "tool.bin"
                val safeName = requestedName
                    .substringAfterLast('/')
                    .replace(Regex("[^A-Za-z0-9_.-]"), "_")
                    .take(64)
                    .ifBlank { "tool.bin" }
                val staging = "/tmp/wlanctl-upload/${UUID.randomUUID()}-$safeName"
                client().upload(bytes, staging)
                args["staging"] = staging
                args["sha256"] = sha256(bytes)
                args["name"] = safeName
            }

            val response = client().execute(procedure.action, args)
            ensureOk(response)

            if (procedure.action == "capture_list") {
                val captures = CaptureInfo.list(response.data.optJSONArray("captures"))
                _state.update { it.copy(captures = captures) }
            }

            pretty(response.data)
        }
    }

    private suspend fun exportCapture(profile: RelayProfile, id: String): String {
        val info = client().execute(
            "capture_info",
            mapOf("iface" to profile.iface, "id" to id)
        )
        ensureOk(info)
        val path = info.data.optString("path", "")
        if (path.isBlank()) throw IllegalStateException("Capture not found: $id")

        val bytes = client().download(path)
        val name = path.substringAfterLast('/').ifBlank { "capture.pcap" }
        val app = getApplication<Application>()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val values = ContentValues().apply {
                put(MediaStore.Downloads.DISPLAY_NAME, name)
                put(MediaStore.Downloads.MIME_TYPE, "application/vnd.tcpdump.pcap")
                put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS + "/WlanRelayConsole")
            }
            val uri = app.contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values)
                ?: throw IllegalStateException("Could not create Downloads entry")
            app.contentResolver.openOutputStream(uri)?.use { it.write(bytes) }
                ?: throw IllegalStateException("Could not write capture")
        } else {
            val dir = File(
                Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS),
                "WlanRelayConsole"
            )
            if (!dir.exists() && !dir.mkdirs()) throw IllegalStateException("Could not create export directory")
            File(dir, name).writeBytes(bytes)
        }

        return "Exported $name (${bytes.size} bytes) to Downloads/WlanRelayConsole"
    }

    private fun perform(label: String, block: suspend () -> String) = viewModelScope.launch {
        _state.update { it.copy(busy = true, error = null, output = "• $label\n\n${it.output}") }
        try {
            val output = block()
            _state.update { it.copy(busy = false, status = "Ready", output = output, error = null) }
        } catch (e: Exception) {
            _state.update {
                it.copy(
                    busy = false,
                    status = "Error",
                    error = e.message ?: "Operation failed",
                    output = e.stackTraceToString().take(4000)
                )
            }
        }
    }

    private fun client(): RelayClient = client ?: throw IllegalStateException("Connect to the relay first")

    private fun ensureProfile(profile: RelayProfile) {
        val active = currentProfile ?: throw IllegalStateException("Connect to the relay first")
        if (active.host != profile.host || active.port != profile.port || active.user != profile.user) {
            throw IllegalStateException("Connection settings changed. Reconnect first.")
        }
    }

    private fun ensureOk(response: RelayResponse) {
        if (!response.ok) throw IllegalStateException(response.error.ifBlank { "Relay agent error" })
    }

    private fun readBytes(uri: Uri): ByteArray {
        return getApplication<Application>().contentResolver.openInputStream(uri)?.use { it.readBytes() }
            ?: throw IllegalStateException("Could not read selected file")
    }

    private fun sha256(bytes: ByteArray): String {
        return MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { "%02x".format(it) }
    }

    private fun pretty(data: JSONObject): String = try {
        data.toString(2)
    } catch (_: Exception) {
        data.toString()
    }

    private fun formatStatus(data: JSONObject): String {
        val device = data.optJSONObject("device") ?: JSONObject()
        val tools = data.optJSONArray("tools")
        val toolNames = if (tools == null) {
            "?"
        } else {
            (0 until tools.length()).joinToString(", ") { i -> tools.optString(i) }
        }
        return listOf(
            "Backend: ${data.optString("backend", "?")}",
            "Interface: ${device.optString("iface", "?")}",
            "Type: ${device.optString("type", "?")}",
            "Address: ${device.optString("addr", "?")}",
            "Channel: ${device.optString("channel", "?")}",
            "Frequency: ${device.optString("freq", "?")}",
            "Driver: ${device.optString("driver", "?")}",
            "Tools: $toolNames",
            "Captures: ${data.optInt("capture_count", 0)}"
        ).joinToString("\n")
    }
}
