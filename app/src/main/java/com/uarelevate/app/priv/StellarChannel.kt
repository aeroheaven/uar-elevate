package com.uarelevate.app.priv

import android.content.Intent
import android.os.ParcelFileDescriptor
import com.uarelevate.app.appContext
import com.uarelevate.app.stellar.NativeStellar
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.io.ByteArrayOutputStream
import java.io.InputStream

/**
 * Stellar channel, using the wire-compatible client vendored under
 * `com.uarelevate.app.stellar` / `com.stellar.server`. The manager
 * (`roro.stellar.manager`) pushes its service binder into our
 * [com.uarelevate.app.stellar.NativeStellarProvider]; from there
 * `IStellarService.newProcess` gives the same shell-level process the Shizuku
 * channel offers.
 */
object StellarChannel : PrivChannel {
    override val kind = ChannelKind.STELLAR
    override val managerPackage = "roro.stellar.manager"

    override fun state(): PrivState = runCatching {
        val binder = NativeStellar.pingBinder()
        val granted = binder && runCatching { NativeStellar.checkSelfPermission() }.getOrDefault(false)
        PrivState(
            binder = binder,
            granted = granted,
            uid = if (granted) runCatching { NativeStellar.getServerUid() }.getOrDefault(-1) else -1,
            detail = when {
                !binder -> "service not running"
                !granted -> "permission not granted"
                else -> "binder alive"
            },
        )
    }.getOrElse { PrivState(detail = it.message ?: "stellar unavailable") }

    override fun requestPermission(requestCode: Int): Boolean = runCatching {
        NativeStellar.requestPermission(requestCode)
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
        val service = NativeStellar.requireService()
        val process = service.newProcess(arrayOf("sh", "-c", command), null, "/data/local/tmp")
        val out = ParcelFileDescriptor.AutoCloseInputStream(process.getInputStream())
        val err = ParcelFileDescriptor.AutoCloseInputStream(process.getErrorStream())
        val input = ParcelFileDescriptor.AutoCloseOutputStream(process.getOutputStream())
        try {
            if (stdin != null) input.write(stdin)
            input.close()
            coroutineScope {
                val outJob = async(Dispatchers.IO) { out.use { readAll(it) } }
                val errJob = async(Dispatchers.IO) { err.use { readAll(it) } }
                val finished = runCatching {
                    process.waitForTimeout(timeoutMs, "ms")
                }.getOrDefault(false)
                if (!finished) {
                    runCatching { process.destroy() }
                    outJob.cancel()
                    errJob.cancel()
                    throw java.io.IOException("channel command timed out")
                }
                ShellResult(
                    code = runCatching { process.exitValue() }.getOrDefault(-1),
                    stdout = (withTimeoutOrNull(10_000L) { outJob.await() } ?: ByteArray(0))
                        .toString(Charsets.UTF_8).trim(),
                    stderr = (withTimeoutOrNull(10_000L) { errJob.await() } ?: ByteArray(0))
                        .toString(Charsets.UTF_8).trim(),
                )
            }
        } finally {
            runCatching { process.destroy() }
        }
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
