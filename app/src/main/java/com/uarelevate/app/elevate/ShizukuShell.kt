package com.uarelevate.app.elevate

import com.uarelevate.app.priv.ChannelKind
import com.uarelevate.app.priv.Channels
import com.uarelevate.app.priv.PrivState

/**
 * Channel-aware stand-in for KernelElevate's `ShizukuShell`.
 *
 * The ported 99491/99235 executor calls exactly `ShizukuShell.exec(...)` and
 * `ShizukuShell.Result`, so the same surface is kept; the commands now run over
 * whichever privileged channel the user selected, Shizuku/Sui or Stellar.
 */
object ActiveChannel {
    var kind: ChannelKind = ChannelKind.AUTO
}

object ShizukuShell {
    /** Kept for callers that report which manager app is expected. */
    const val PACKAGE = "moe.shizuku.privileged.api"

    data class Result(
        val code: Int,
        val stdout: String,
        val stderr: String,
    ) {
        val output: String
            get() = listOf(stdout, stderr).filter { it.isNotBlank() }.joinToString("\n").trim()
    }

    fun state(): PrivState = Channels.state(ActiveChannel.kind)

    fun channel() = Channels.active(ActiveChannel.kind)

    suspend fun exec(
        command: String,
        stdin: ByteArray? = null,
        timeoutMs: Long = 120_000L,
    ): Result {
        val channel = Channels.active(ActiveChannel.kind)
            ?: throw IllegalStateException("没有可用的授权通道（Shizuku / Stellar 未运行或未授权）")
        val result = channel.exec(command, stdin, timeoutMs)
        return Result(result.code, result.stdout, result.stderr)
    }
}
