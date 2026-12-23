package com.uarelevate.app.priv

import android.content.Intent
import android.content.pm.PackageManager
import com.uarelevate.app.appContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import rikka.shizuku.Shizuku
import java.io.ByteArrayOutputStream
import java.io.InputStream

/**
 * Shizuku / Sui channel. `Shizuku.newProcess` is hidden from the public API
 * surface, so it is reached reflectively - the same call the Shell command in
 * Shizuku's own app performs.
 */
object ShizukuChannel : PrivChannel {
    override val kind = ChannelKind.SHIZUKU
    override val managerPackage = "moe.shizuku.privileged.api"

    override fun state(): PrivState = runCatching {
        val binder = Shizuku.pingBinder()
        val granted = binder && Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED
        PrivState(
            binder = binder,
            granted = granted,
            uid = if (granted) Shizuku.getUid() else -1,
            detail = if (binder) "binder alive" else "service not running",
        )
    }.getOrElse { PrivState(detail = it.message ?: "shizuku unavailable") }

    override fun requestPermission(requestCode: Int): Boolean = runCatching {
        Shizuku.requestPermission(requestCode)
        true
    }.getOrDefault(false)

    override fun launchManager(): Boolean = runCatching {
        val intent = appContext.packageManager
            .getLaunchIntentForPackage(managerPackage) ?: return@runCatching false
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        appContext.startActivity(intent)
        true
    }.getOrDefault(false)

    override suspend fun exec(
        command: String,
        stdin: ByteArray?,
        timeoutMs: Long,
    ): ShellResult = withContext(Dispatchers.IO) {
        val process = newProcess(arrayOf("sh", "-c", command))
        try {
            if (stdin != null) process.outputStream.use { it.write(stdin) }
            else process.outputStream.close()
            coroutineScope {
                val out = async(Dispatchers.IO) { process.inputStream.use { readAll(it) } }
                val err = async(Dispatchers.IO) { process.errorStream.use { readAll(it) } }
                val code = awaitExit(process, timeoutMs)
                    ?: run {
                        process.destroyForcibly()
                        out.cancel()
                        err.cancel()
                        throw java.io.IOException("channel command timed out")
                    }
                ShellResult(
                    code = code,
                    stdout = (withTimeoutOrNull(10_000L) { out.await() } ?: ByteArray(0))
                        .toString(Charsets.UTF_8).trim(),
                    stderr = (withTimeoutOrNull(10_000L) { err.await() } ?: ByteArray(0))
                        .toString(Charsets.UTF_8).trim(),
                )
            }
        } finally {
            runCatching { process.destroy() }
        }
    }

    private suspend fun awaitExit(process: Process, timeoutMs: Long): Int? {
        val deadline = System.nanoTime() + timeoutMs * 1_000_000L
        while (System.nanoTime() < deadline) {
            val code = runCatching { process.exitValue() }.getOrNull()
            if (code != null) return code
            delay(50)
        }
        return null
    }

    /** ShizukuRemoteProcess implements this reflectively; keep the call in one place. */
    private fun newProcess(argv: Array<String>): Process {
        val method = Shizuku::class.java.getDeclaredMethod(
            "newProcess",
            Array<String>::class.java,
            Array<String>::class.java,
            String::class.java,
        )
        method.isAccessible = true
        return method.invoke(null, argv, null, "/data/local/tmp") as Process
    }

    private fun readAll(input: InputStream): ByteArray {
        val output = ByteArrayOutputStream()
        val buffer = ByteArray(16 * 1024)
        while (true) {
            val read = input.read(buffer)
            if (read <= 0) break
            output.write(buffer, 0, read)
        }
        return output.toByteArray()
    }
}
