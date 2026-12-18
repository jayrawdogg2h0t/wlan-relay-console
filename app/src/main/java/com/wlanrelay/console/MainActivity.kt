package com.wlanrelay.console

import android.Manifest
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.View
import android.widget.ArrayAdapter
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.Spinner
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.google.android.material.button.MaterialButton
import com.google.android.material.card.MaterialCardView
import com.google.android.material.switchmaterial.SwitchMaterial
import com.wlanrelay.usb.UsbCaptureController
import com.wlanrelay.usb.UsbWifiBridge
import kotlinx.coroutines.launch

class MainActivity : AppCompatActivity() {
    private val vm: RelayViewModel by viewModels()

    private lateinit var editHost: EditText
    private lateinit var editPort: EditText
    private lateinit var editUser: EditText
    private lateinit var editPassword: EditText
    private lateinit var editPrivateKey: EditText
    private lateinit var editKeyPassphrase: EditText
    private lateinit var editFingerprint: EditText
    private lateinit var editIface: EditText
    private lateinit var editAgentPath: EditText
    private lateinit var buttonConnect: MaterialButton
    private lateinit var textConnectionStatus: TextView
    private lateinit var buttonRefresh: MaterialButton
    private lateinit var textDashboard: TextView
    private lateinit var switchMonitor: SwitchMaterial
    private lateinit var editChannel: EditText
    private lateinit var spinnerBand: Spinner
    private lateinit var buttonApplyMonitor: MaterialButton
    private lateinit var checkAuthorized: CheckBox
    private lateinit var proceduresContainer: LinearLayout
    private lateinit var buttonListCaptures: MaterialButton
    private lateinit var textCaptures: TextView
    private lateinit var textOutput: TextView
    private lateinit var buttonUsbCaptureStart: MaterialButton
    private lateinit var buttonUsbCaptureStop: MaterialButton
    private lateinit var textUsbStatus: TextView
    private lateinit var usbCaptureController: UsbCaptureController

    private val argViews = mutableMapOf<String, MutableMap<String, View>>()
    private val fileUris = mutableMapOf<String, Uri>()
    private val fileButtons = mutableMapOf<String, MaterialButton>()
    private var pendingFileKey: String? = null

    private val pickLauncher = registerForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        val key = pendingFileKey
        pendingFileKey = null
        if (uri != null && key != null) {
            fileUris[key] = uri
            fileButtons[key]?.text = "Selected: ${uri.lastPathSegment ?: "file"}"
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)
        bindViews()
        setupBandSpinner()
        usbCaptureController = UsbCaptureController(this) { message ->
            textUsbStatus.text = message
            textOutput.text = message
        }

        buttonConnect.setOnClickListener { vm.connect(readProfile()) }
        buttonRefresh.setOnClickListener { vm.refreshStatus(readProfile()) }
        buttonApplyMonitor.setOnClickListener {
            val channel = editChannel.text.toString().toIntOrNull() ?: 6
            vm.setMonitor(
                readProfile(),
                switchMonitor.isChecked,
                channel,
                spinnerBand.selectedItem?.toString() ?: "HT20"
            )
        }
        buttonListCaptures.setOnClickListener { vm.listCaptures(readProfile()) }
        buttonUsbCaptureStart.setOnClickListener { startLocalUsbCapture(readChannel(), readBand()) }
        buttonUsbCaptureStop.setOnClickListener { usbCaptureController.stop() }
        checkAuthorized.setOnCheckedChangeListener { _, checked -> vm.setAuthorized(checked) }

        renderProcedures(vm.procedures)
        observeState()
    }

    override fun onStart() {
        super.onStart()
        usbCaptureController.register()
    }

    override fun onStop() {
        usbCaptureController.unregister()
        super.onStop()
    }

    private fun bindViews() {
        editHost = findViewById(R.id.editHost)
        editPort = findViewById(R.id.editPort)
        editUser = findViewById(R.id.editUser)
        editPassword = findViewById(R.id.editPassword)
        editPrivateKey = findViewById(R.id.editPrivateKey)
        editKeyPassphrase = findViewById(R.id.editKeyPassphrase)
        editFingerprint = findViewById(R.id.editFingerprint)
        editIface = findViewById(R.id.editIface)
        editAgentPath = findViewById(R.id.editAgentPath)
        buttonConnect = findViewById(R.id.buttonConnect)
        textConnectionStatus = findViewById(R.id.textConnectionStatus)
        buttonRefresh = findViewById(R.id.buttonRefresh)
        textDashboard = findViewById(R.id.textDashboard)
        switchMonitor = findViewById(R.id.switchMonitor)
        editChannel = findViewById(R.id.editChannel)
        spinnerBand = findViewById(R.id.spinnerBand)
        buttonApplyMonitor = findViewById(R.id.buttonApplyMonitor)
        checkAuthorized = findViewById(R.id.checkAuthorized)
        proceduresContainer = findViewById(R.id.proceduresContainer)
        buttonListCaptures = findViewById(R.id.buttonListCaptures)
        textCaptures = findViewById(R.id.textCaptures)
        textOutput = findViewById(R.id.textOutput)
        buttonUsbCaptureStart = findViewById(R.id.buttonUsbCaptureStart)
        buttonUsbCaptureStop = findViewById(R.id.buttonUsbCaptureStop)
        textUsbStatus = findViewById(R.id.textUsbStatus)
    }

    private fun setupBandSpinner() {
        val bands = listOf("HT20", "HT40+", "HT40-", "VHT80")
        spinnerBand.adapter = ArrayAdapter(this, android.R.layout.simple_spinner_item, bands).apply {
            setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item)
        }
    }

    private fun readProfile(): RelayProfile = RelayProfile(
        host = editHost.text.toString().trim(),
        port = editPort.text.toString().toIntOrNull() ?: 22,
        user = editUser.text.toString().trim(),
        password = editPassword.text.toString(),
        privateKey = editPrivateKey.text.toString(),
        keyPassphrase = editKeyPassphrase.text.toString(),
        fingerprint = editFingerprint.text.toString().trim(),
        iface = editIface.text.toString().trim(),
        agentPath = editAgentPath.text.toString().trim().ifBlank { "/opt/wlanctl/agent.py" }
    )

    private fun readChannel(): Int = editChannel.text.toString().toIntOrNull() ?: 6

    private fun readBand(): String = spinnerBand.selectedItem?.toString() ?: "HT20"

    private fun startLocalUsbCapture(channel: Int, band: String) {
        usbCaptureController.start(
            channel,
            UsbWifiBridge.widthFromBand(band),
            "${filesDir}/local-usb-capture"
        )
    }

    private fun renderProcedures(procedures: List<Procedure>) {
        proceduresContainer.removeAllViews()
        argViews.clear()
        fileUris.clear()
        fileButtons.clear()

        procedures.forEach { procedure ->
            val card = MaterialCardView(this).apply {
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply { topMargin = dp(8) }
                radius = dp(10).toFloat()
                cardElevation = 0f
                setCardBackgroundColor(ContextCompat.getColor(this@MainActivity, R.color.surface_2))
            }

            val box = LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(12), dp(12), dp(12), dp(12))
            }

            box.addView(TextView(this).apply {
                text = procedure.label
                setTextColor(ContextCompat.getColor(this@MainActivity, R.color.text))
                textSize = 16f
                typeface = android.graphics.Typeface.DEFAULT_BOLD
            })

            if (procedure.description.isNotBlank()) {
                box.addView(TextView(this).apply {
                    text = procedure.description
                    setTextColor(ContextCompat.getColor(this@MainActivity, R.color.muted))
                    textSize = 12f
                })
            }

            val views = mutableMapOf<String, View>()
            procedure.args.filter { it.type != "hidden" }.forEach { arg ->
                val view: View = when (arg.type) {
                    "bool" -> SwitchMaterial(this).apply {
                        text = arg.label
                        isChecked = arg.default.equals("true", true)
                        setTextColor(ContextCompat.getColor(this@MainActivity, R.color.text))
                    }

                    "select" -> Spinner(this).apply {
                        adapter = ArrayAdapter(
                            this@MainActivity,
                            android.R.layout.simple_spinner_item,
                            arg.options
                        ).apply { setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item) }
                        val index = arg.options.indexOf(arg.default)
                        if (index >= 0) setSelection(index)
                    }

                    "file" -> MaterialButton(this).apply {
                        text = "Choose ${arg.label}"
                        setOnClickListener {
                            pendingFileKey = "${procedure.id}|${arg.key}"
                            pickLauncher.launch("*/*")
                        }
                        fileButtons["${procedure.id}|${arg.key}"] = this
                    }

                    else -> EditText(this).apply {
                        hint = arg.label
                        setText(arg.default)
                        setTextColor(ContextCompat.getColor(this@MainActivity, R.color.text))
                        setHintTextColor(ContextCompat.getColor(this@MainActivity, R.color.muted))
                        if (arg.type == "number") inputType = android.text.InputType.TYPE_CLASS_NUMBER
                    }
                }
                views[arg.key] = view
                box.addView(view)
            }
            argViews[procedure.id] = views

            box.addView(MaterialButton(this).apply {
                text = "Run ${procedure.label}"
                setOnClickListener { onRunProcedure(procedure) }
            })

            card.addView(box)
            proceduresContainer.addView(card)
        }
    }

    private fun onRunProcedure(procedure: Procedure) {
        if (procedure.action == "usb_capture") {
            val values = collectValues(procedure)
            val channel = values["channel"]?.toIntOrNull() ?: readChannel()
            val band = values["band"]?.takeIf { it.isNotBlank() } ?: readBand()
            startLocalUsbCapture(channel, band)
            return
        }

        if (procedure.action == "download_capture" &&
            Build.VERSION.SDK_INT < Build.VERSION_CODES.Q &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.WRITE_EXTERNAL_STORAGE) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(Manifest.permission.WRITE_EXTERNAL_STORAGE), 42)
            Toast.makeText(this, "Grant storage access, then tap export again", Toast.LENGTH_SHORT).show()
            return
        }

        if (procedure.dangerous && !checkAuthorized.isChecked) {
            Toast.makeText(this, "Confirm authorization first", Toast.LENGTH_SHORT).show()
            return
        }

        val fileKey = procedure.args.firstOrNull { it.type == "file" }
            ?.let { "${procedure.id}|${it.key}" }
        vm.runProcedure(readProfile(), procedure, collectValues(procedure), fileKey?.let { fileUris[it] })
    }

    private fun collectValues(procedure: Procedure): Map<String, String> {
        val result = mutableMapOf<String, String>()
        procedure.args.forEach { arg ->
            val view = argViews[procedure.id]?.get(arg.key)
            result[arg.key] = when (view) {
                is SwitchMaterial -> view.isChecked.toString()
                is Spinner -> view.selectedItem?.toString() ?: ""
                is EditText -> view.text.toString()
                else -> arg.default
            }
        }
        return result
    }

    private fun observeState() {
        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                vm.state.collect { state ->
                    buttonConnect.isEnabled = !state.busy
                    buttonRefresh.isEnabled = !state.busy
                    buttonApplyMonitor.isEnabled = !state.busy
                    buttonListCaptures.isEnabled = !state.busy

                    textConnectionStatus.text = if (state.connected) {
                        "Connected${state.hostKeyFingerprint?.let { " · ${it.take(23)}…" } ?: ""}"
                    } else {
                        getString(R.string.not_connected)
                    }
                    textDashboard.text = state.status
                    textOutput.text = if (state.error.isNullOrBlank()) {
                        state.output
                    } else {
                        "Error: ${state.error}\n\n${state.output}"
                    }
                    textCaptures.text = if (state.captures.isEmpty()) {
                        ""
                    } else {
                        state.captures.joinToString("\n") { c ->
                            "${c.id}  ${if (c.running) "running" else "stopped"}  ${c.size} bytes"
                        }
                    }
                }
            }
        }
    }

    private fun dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()
}
