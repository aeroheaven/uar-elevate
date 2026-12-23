package com.uarelevate.app.priv

import java.io.Closeable

/** Privileged transport the app is allowed to use, picked manually. */
enum class ChannelKind(val label: String) {
    AUTO("自动"),
    SHIZUKU("Shizuku / Sui"),
    STELLAR("Stellar"),
    ;

    companion object {
        fun from(value: String): ChannelKind =
            entries.firstOrNull { it.name == value } ?: AUTO
    }
}

data class PrivState(
    val binder: Boolean = false,
    val granted: Boolean = false,
    val uid: Int = -1,
    val detail: String = "",
)

data class ShellResult(
    val code: Int,
    val stdout: String,
    val stderr: String,
) {
    val output: String
        get() = listOf(stdout, stderr).filter { it.isNotBlank() }.joinToString("\n").trim()
}

/**
 * A shell-level (uid 2000) channel. The exploit must not run as the app uid:
 * the app domain blocks part of the setup the payload relies on.
 */
interface PrivChannel {
    val kind: ChannelKind

    /** Package name of the manager app that provides this channel. */
    val managerPackage: String

    fun state(): PrivState

    fun requestPermission(requestCode: Int): Boolean

    fun launchManager(): Boolean

    suspend fun exec(
        command: String,
        stdin: ByteArray? = null,
        timeoutMs: Long = 120_000L,
    ): ShellResult

    /**
     * Uploads [bytes] to [remote] through the channel. The content goes over
     * stdin instead of argv so a full payload never hits the argv size limit.
     */
    suspend fun push(remote: String, bytes: ByteArray, mode: Int = 755): ShellResult =
        exec(
            command = "mkdir -p \$(dirname $remote); cat > $remote; chmod $mode $remote; ls -l $remote",
            stdin = bytes,
            timeoutMs = 120_000L,
        )
}

/** Handle on a process that outlives one command, e.g. a root shell. */
interface ShellSession : Closeable {
    fun write(command: String)
    suspend fun drain(): String
}

interface ChannelProcess : Closeable {
    val inputStream: java.io.InputStream
    val outputStream: java.io.OutputStream
    val errorStream: java.io.InputStream
    fun exitValue(): Int
    fun destroy()
    val isAlive: Boolean
}
