package com.uarelevate.app.payload

import com.uarelevate.app.RootManager
import com.uarelevate.app.appContext
import com.uarelevate.app.priv.ChannelKind
import com.uarelevate.app.priv.Channels

/**
 * Deploys the CVE-2026-143204 UAR payload over the selected channel and
 * collects its output.
 *
 * On success the payload execs `/system/bin/sh` as root in the same process, so
 * the command text for the manager step is handed to that shell straight away
 * over stdin: it waits in the pipe and runs the moment the exploit wins. That
 * avoids needing a second, separate elevation for the activation step.
 */
object Payload {
    const val REMOTE_BIN = "/data/local/tmp/uar204"
    const val REMOTE_CONF = "/data/local/tmp/uar204.conf"
    const val ASSET = "cve/uar204"

    fun assetKeys(): List<String> = runCatching {
        appContext.assets.list("cve")?.toList() ?: emptyList()
    }.getOrDefault(emptyList())

    fun assetBytes(): ByteArray? = runCatching {
        appContext.assets.open(ASSET).readBytes()
    }.getOrNull()

    /** KMI baseline ksud expects, derived from the release the user's boot image carries. */
    fun kmiFor(release: String?): String = when {
        release == null -> "android13-5.15"
        release.startsWith("5.10.") -> "android12-5.10"
        release.startsWith("6.1.") -> "android14-6.1"
        release.startsWith("6.6.") -> "android15-6.6"
        else -> "android13-5.15"
    }

    fun activationScript(manager: RootManager, kmi: String): String = when (manager.mode) {
        RootManager.Mode.LATE_LOAD -> listOf(
            "id",
            "KS=/data/adb/ksud",
            "[ -x \$KS ] || KS=/data/adb/ksu/bin/ksud",
            "if [ -x \$KS ]; then \$KS late-load --kmi $kmi --allow-shell; " +
                "else echo \"ksud not found: install ${manager.label} first\"; fi",
            "grep -w ${manager.moduleName} /proc/modules || true",
            "id",
            "exit",
        ).joinToString("\n")
        RootManager.Mode.BOOT_PATCH -> listOf(
            "id",
            "echo \"${manager.label} is a boot-image manager: it cannot attach to a running kernel\"",
            "echo \"this run stops at the temporary root; boot a ${manager.label}-patched image for it\"",
            "exit",
        ).joinToString("\n")
    }

    suspend fun run(
        kind: ChannelKind,
        manager: RootManager,
        kmi: String,
        conf: String,
        onLog: (String) -> Unit,
    ): Int {
        val channel = Channels.active(kind)
        if (channel == null) {
            onLog("[!] no authorized channel: start Shizuku or Stellar and grant this app")
            return 1
        }
        val state = channel.state()
        if (!state.granted) {
            onLog("[!] ${channel.kind.label} is not authorized")
            return 1
        }
        onLog("[*] channel=${channel.kind.label} uid=${state.uid}")

        val bytes = assetBytes()
        if (bytes == null) {
            onLog("[!] payload asset $ASSET is missing from this build")
            return 1
        }
        onLog("[*] payload: ${bytes.size} bytes")

        channel.push(REMOTE_BIN, bytes).let { result ->
            if (result.code != 0) {
                onLog("[!] deploy failed: ${result.output}")
                return 1
            }
        }
        channel.push(REMOTE_CONF, conf.toByteArray(), mode = 600).let { result ->
            if (result.code != 0) {
                onLog("[!] config deploy failed: ${result.output}")
                return 1
            }
        }

        onLog("[*] manager=${manager.label} (${manager.mode.name}) kmi=$kmi")
        val script = activationScript(manager, kmi)
        val result = channel.exec(
            command = "$REMOTE_BIN --config $REMOTE_CONF",
            stdin = script.toByteArray(),
            timeoutMs = 300_000L,
        )
        result.output.lineSequence().filter { it.isNotBlank() }.forEach(onLog)
        onLog("[*] payload exit=${result.code}")
        return result.code
    }
}
