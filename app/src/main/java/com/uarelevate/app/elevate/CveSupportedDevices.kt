package com.uarelevate.app.elevate

import com.uarelevate.app.boot.Bin
import com.uarelevate.app.boot.ByteSearch
import com.uarelevate.app.boot.BtfParser
import com.uarelevate.app.boot.KallsymsParser
import com.uarelevate.app.boot.BootImage
import com.uarelevate.app.boot.BootImageLoader
import com.uarelevate.app.boot.VendorBootParser

import android.content.Context
import org.json.JSONObject

/**
 * `assets/cve/devices.json` 的唯一读取入口。
 *
 * 配置选择列表与启动时的自动选择都以这里的 `kernel` 字段为准，按完整
 * release 字符串精确匹配；不在列表中的内核不会展示，也不能运行。
 */
object CveSupportedDevices {

    private const val ASSET = CveAssets.DEVICES

    data class Entry(
        val brand: String,
        val model: String,
        val android: String,
        val kernel: String,
    ) {
        /** 配置列表里展示的名称：机型 · 系统版本。 */
        val label: String
            get() {
                val device = listOf(brand, model)
                    .filter { it.isNotBlank() }
                    .joinToString(" ")
                return when {
                    device.isEmpty() -> android
                    android.isEmpty() -> device
                    else -> "$device · $android"
                }
            }
    }

    fun load(context: Context): List<Entry> = runCatching {
        val text = context.assets.open(ASSET).bufferedReader().use { it.readText() }
        val devices = JSONObject(text).getJSONArray("devices")
        buildList {
            for (i in 0 until devices.length()) {
                val device = devices.optJSONObject(i) ?: continue
                val versions = device.optJSONArray("versions") ?: continue
                for (j in 0 until versions.length()) {
                    val version = versions.optJSONObject(j) ?: continue
                    val kernel = version.optString("kernel")
                    if (kernel.isBlank()) continue
                    add(
                        Entry(
                            brand = device.optString("brand"),
                            model = device.optString("model"),
                            android = version.optString("android"),
                            kernel = kernel,
                        ),
                    )
                }
            }
        }
    }.getOrDefault(emptyList())

    fun byKernel(context: Context, release: String): Entry? =
        load(context).firstOrNull { it.kernel == release }

    fun isSupported(context: Context, release: String): Boolean =
        byKernel(context, release) != null
}
