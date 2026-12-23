package com.uarelevate.app.util

import android.content.Context
import com.uarelevate.app.priv.ChannelKind
import com.uarelevate.app.priv.Channels
import java.io.File

/**
 * Clears logs and per-run leftovers on every app start, before the user does
 * anything.
 *
 * Two sides get cleaned:
 *  - local: the boot image copied in for parsing and the exported log zips
 *    under `cache/exports`;
 *  - device: the per-run payloads, profiles and logs under `/data/local/tmp`
 *    that the three engines leave behind.
 *
 * Files the previous run left as root cannot be removed by the shell user
 * (`/data/local/tmp` carries the sticky bit). Those are reported as `kept`
 * instead of being silently ignored - and they are the reason every engine
 * writes under a timestamped name rather than overwriting.
 */
object StartupCleanup {
    private val remoteTargets = listOf(
        "/data/local/tmp/cve99491-*",
        "/data/local/tmp/ek99235-*",
        "/data/local/tmp/uar204",
        "/data/local/tmp/uar204.conf",
        "/data/local/tmp/vr_patch_ok",
        "/data/local/tmp/cve99491.ksu.out",
        "/data/local/tmp/pstore/cve99491.*",
    )

    /** Process-wide: a rotation must not wipe the log the user is reading. */
    private var done = false

    private fun script(): String = buildString {
        appendLine("for f in ${remoteTargets.joinToString(" ")}; do")
        appendLine("  [ -e \"$f\" ] || continue")
        appendLine("  if rm -f \"$f\" 2>/dev/null; then echo \"removed $f\"; else echo \"kept $f\"; fi")
        appendLine("done")
    }

    suspend fun once(context: Context, kind: ChannelKind, onLog: (String) -> Unit): Int {
        if (done) return -1
        done = true
        return run(context, kind, onLog)
    }

    suspend fun run(context: Context, kind: ChannelKind, onLog: (String) -> Unit): Int {
        var removed = 0

        File(context.cacheDir, "boot.img").takeIf { it.isFile }?.let { file ->
            if (file.delete()) {
                removed++
                onLog("[clean] removed local ${file.name}")
            }
        }
        File(context.cacheDir, "exports").listFiles()?.forEach { file ->
            if (file.delete()) {
                removed++
                onLog("[clean] removed local exports/${file.name}")
            }
        }

        val channel = Channels.active(kind)
        if (channel == null) {
            onLog("[clean] 设备侧未清理：没有可用的授权通道")
            return removed
        }
        if (!channel.state().granted) {
            onLog("[clean] 设备侧未清理：${channel.kind.label} 未授权")
            return removed
        }
        val result = runCatching { channel.exec(script(), timeoutMs = 30_000L) }.getOrNull()
        if (result == null) {
            onLog("[clean] 设备侧清理失败：通道调用异常")
            return removed
        }
        result.stdout.lineSequence().filter { it.isNotBlank() }.forEach { line ->
            if (line.startsWith("removed")) removed++
            onLog("[clean] $line")
        }
        if (result.code != 0) onLog("[clean] 清理命令返回 ${result.code}")
        return removed
    }
}
