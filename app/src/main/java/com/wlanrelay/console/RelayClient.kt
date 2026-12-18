package com.wlanrelay.console

import android.util.Base64
import com.jcraft.jsch.ChannelExec
import com.jcraft.jsch.ChannelSftp
import com.jcraft.jsch.JSch
import com.jcraft.jsch.Session
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.security.MessageDigest
import java.util.UUID

class RelayClient {
    private var session: Session? = null
    private var profile: RelayProfile? = null
    private var fingerprint: String? = null

    fun connected(): Boolean = session?.isConnected == true

    fun currentFingerprint(): String? = fingerprint

    suspend fun connect(profile: RelayProfile, expectedFingerprint: String): String = withContext(Dispatchers.IO) {
        close()
        val jsch = JSch()
        if (profile.privateKey.isNotBlank()) {
            jsch.addIdentity(
                "wlan-relay",
                profile.privateKey.toByteArray(),
                null,
                profile.keyPassphrase.toByteArray()
            )
        }
        val newSession = jsch.getSession(profile.user, profile.host, profile.port)
        newSession.setConfig("StrictHostKeyChecking", "no")
        newSession.setConfig("ServerAliveInterval", "30")
        if (profile.password.isNotBlank()) {
            newSession.setPassword(profile.password)
        }
        newSession.connect(15000)

        val encodedKey = newSession.hostKey?.key
            ?: throw IllegalStateException("Relay did not provide a host key")
        val keyBytes = Base64.decode(encodedKey, Base64.DEFAULT)
        val actual = sha256Hex(keyBytes)
        if (expectedFingerprint.isNotBlank() && !normalize(expectedFingerprint).equals(normalize(actual), true)) {
            newSession.disconnect()
            throw SecurityException("Host key mismatch. Expected $expectedFingerprint but got $actual")
        }

        session = newSession
        this@RelayClient.profile = profile
        fingerprint = actual
        actual
    }

    suspend fun execute(action: String, args: Map<String, String> = emptyMap()): RelayResponse =
        withContext(Dispatchers.IO) {
            val activeSession = requireSession()
            val activeProfile = requireProfile()
            val request = JSONObject().apply {
                put("v", 1)
                put("id", UUID.randomUUID().toString())
                put("action", action)
                put("args", JSONObject(args))
            }
            val payload = Base64.encodeToString(
                request.toString().toByteArray(),
                Base64.URL_SAFE or Base64.NO_WRAP
            )
            val command = "${validateAgentPath(activeProfile.agentPath)} request $payload"
            val channel = activeSession.openChannel("exec") as ChannelExec
            channel.setCommand(command)
            channel.setInputStream(null)

            val stdout: String
            val stderr: String
            val exitStatus: Int
            try {
                channel.connect(15000)
                val out = channel.inputStream.bufferedReader().use { it.readText() }
                val err = channel.errStream.bufferedReader().use { it.readText() }
                while (!channel.isClosed) {
                    Thread.sleep(50)
                }
                stdout = out
                stderr = err
                exitStatus = channel.exitStatus
            } finally {
                channel.disconnect()
            }

            val parsed = parseResponse(stdout, stderr, exitStatus)
            parsed
        }

    suspend fun upload(bytes: ByteArray, remotePath: String) = withContext(Dispatchers.IO) {
        val sftp = requireSession().openChannel("sftp") as ChannelSftp
        sftp.connect(15000)
        try {
            ensureParent(sftp, remotePath)
            sftp.put(ByteArrayInputStream(bytes), remotePath)
        } finally {
            sftp.disconnect()
        }
    }

    suspend fun download(remotePath: String): ByteArray = withContext(Dispatchers.IO) {
        val sftp = requireSession().openChannel("sftp") as ChannelSftp
        sftp.connect(15000)
        try {
            sftp.get(remotePath).use { it.readBytes() }
        } finally {
            sftp.disconnect()
        }
    }

    fun close() {
        session?.disconnect()
        session = null
        profile = null
        fingerprint = null
    }

    private fun requireSession(): Session = session?.takeIf { it.isConnected }
        ?: throw IllegalStateException("Connect to the relay first")

    private fun requireProfile(): RelayProfile = profile
        ?: throw IllegalStateException("Connect to the relay first")

    private fun ensureParent(sftp: ChannelSftp, remotePath: String) {
        val parent = remotePath.substringBeforeLast('/', "")
        if (parent.isBlank() || parent == remotePath) return
        var current = ""
        for (part in parent.trim('/').split('/')) {
            if (part.isBlank()) continue
            current += "/$part"
            try {
                sftp.stat(current)
            } catch (_: Exception) {
                sftp.mkdir(current)
            }
        }
    }

    private fun parseResponse(stdout: String, stderr: String, exitStatus: Int): RelayResponse {
        val start = stdout.indexOf('{')
        val end = stdout.lastIndexOf('}')
        if (start < 0 || end <= start) {
            throw IllegalStateException(
                "Relay agent returned no JSON (exit $exitStatus). stderr: ${stderr.take(1000)} stdout: ${stdout.take(1000)}"
            )
        }
        val json = JSONObject(stdout.substring(start, end + 1))
        return RelayResponse(
            ok = json.optBoolean("ok", false),
            data = json.optJSONObject("data") ?: JSONObject(),
            error = json.optString("error", ""),
            id = json.optString("id", "")
        )
    }

    private fun validateAgentPath(path: String): String {
        if (!path.matches(Regex("^[A-Za-z0-9_./-]{1,160}$"))) {
            throw IllegalArgumentException("Invalid agent path")
        }
        return path
    }

    private fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return digest.joinToString(":") { "%02X".format(it) }
    }

    private fun normalize(value: String): String = value.replace(":", "").replace(" ", "").trim()
}
