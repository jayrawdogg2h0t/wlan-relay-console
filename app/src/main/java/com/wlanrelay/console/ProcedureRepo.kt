package com.wlanrelay.console

import android.content.Context
import org.json.JSONObject

class ProcedureRepo(private val procedures: List<Procedure>) {
    fun all(): List<Procedure> = procedures

    companion object {
        fun load(context: Context): ProcedureRepo {
            val raw = context.assets.open("procedures.json").bufferedReader().use { it.readText() }
            val root = JSONObject(raw)
            val array = root.optJSONArray("procedures") ?: return ProcedureRepo(emptyList())
            val result = mutableListOf<Procedure>()
            for (i in 0 until array.length()) {
                val item = array.optJSONObject(i) ?: continue
                val args = item.optJSONArray("args")
                val parsedArgs = mutableListOf<ProcedureArg>()
                if (args != null) {
                    for (j in 0 until args.length()) {
                        val arg = args.optJSONObject(j) ?: continue
                        val options = arg.optJSONArray("options")
                        val parsedOptions = mutableListOf<String>()
                        if (options != null) {
                            for (k in 0 until options.length()) {
                                parsedOptions.add(options.optString(k))
                            }
                        }
                        parsedArgs.add(
                            ProcedureArg(
                                key = arg.optString("key", ""),
                                label = arg.optString("label", arg.optString("key", "")),
                                type = arg.optString("type", "text"),
                                default = arg.optString("default", ""),
                                options = parsedOptions
                            )
                        )
                    }
                }
                result.add(
                    Procedure(
                        id = item.optString("id", ""),
                        label = item.optString("label", item.optString("id", "")),
                        description = item.optString("description", ""),
                        action = item.optString("action", ""),
                        args = parsedArgs,
                        dangerous = item.optBoolean("dangerous", false)
                    )
                )
            }
            return ProcedureRepo(result)
        }
    }
}
