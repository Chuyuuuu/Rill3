package com.chuyuuuu.rill.data

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

class PreferencesStore(context: Context) {
    private val dir: File = context.filesDir
    private val nodesFile = File(dir, "nodes.json")
    private val subsFile = File(dir, "subscriptions.json")
    private val settingsFile = File(dir, "settings.json")

    @Synchronized
    fun loadBundle(): NodeBundle {
        if (!nodesFile.exists()) return NodeBundle()
        return runCatching {
            NodeBundle.fromJson(JSONObject(nodesFile.readText(Charsets.UTF_8)))
        }.getOrDefault(NodeBundle())
    }

    @Synchronized
    fun saveBundle(bundle: NodeBundle) {
        writeAtomic(nodesFile, bundle.toJson().toString(2) + "\n")
    }

    @Synchronized
    fun loadSubscriptions(): List<SubscriptionItem> {
        if (!subsFile.exists()) return emptyList()
        return runCatching {
            val arr = JSONArray(subsFile.readText(Charsets.UTF_8))
            buildList {
                for (i in 0 until arr.length()) {
                    arr.optJSONObject(i)?.let { add(SubscriptionItem.fromJson(it)) }
                }
            }
        }.getOrDefault(emptyList())
    }

    @Synchronized
    fun saveSubscriptions(list: List<SubscriptionItem>) {
        val arr = JSONArray()
        list.forEach { arr.put(it.toJson()) }
        writeAtomic(subsFile, arr.toString(2) + "\n")
    }

    @Synchronized
    fun loadSettings(): AppSettings {
        if (!settingsFile.exists()) return AppSettings()
        return runCatching {
            AppSettings.fromJson(JSONObject(settingsFile.readText(Charsets.UTF_8)))
        }.getOrDefault(AppSettings())
    }

    @Synchronized
    fun saveSettings(settings: AppSettings) {
        writeAtomic(settingsFile, settings.toJson().toString(2) + "\n")
    }

    private fun writeAtomic(target: File, content: String) {
        val tmp = File(target.parentFile, target.name + ".tmp")
        tmp.writeText(content, Charsets.UTF_8)
        if (!tmp.renameTo(target)) {
            target.writeText(content, Charsets.UTF_8)
            tmp.delete()
        }
    }
}
