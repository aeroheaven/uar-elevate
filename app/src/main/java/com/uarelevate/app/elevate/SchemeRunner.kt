package com.uarelevate.app.elevate

import android.content.Context
import com.uarelevate.app.RootManager
import com.uarelevate.app.Scheme
import java.io.File

/**
 * Drives the two ported schemes end to end: derive the profile from the boot
 * image the user selected, push payload + profile + modules, run, then verify
 * the manager.
 *
 * The profile is always derived from the image on disk - never from the kernel
 * the app happens to be running on - because the boot image is the object the
 * user chose and can inspect.
 */
object SchemeRunner {
    suspend fun run(
        context: Context,
        scheme: Scheme,
        manager: RootManager,
        boot: File,
        onLog: (String) -> Unit,
    ): Int {
        if (!boot.isFile) {
            onLog("[!] 还没有可用的 boot 镜像，先在第 2 步选择")
            return 1
        }
        val analyzer = CveOfflineAnalyzer(context)
        onLog("[*] 解析 boot 镜像：${boot.name} (${boot.length()} bytes)")
        val result = analyzer.analyze(boot)
        result.log.filter { it.isNotBlank() }.forEach(onLog)
        result.error?.let { onLog("[!] analyze: $it") }
        result.checks.filter { !it.ok }.forEach { check ->
            val tag = if (check.required) "check" else "check/opt"
            onLog("[$tag] ${check.id}: ${check.detail}")
        }
        val constants = result.constants
        if (constants == null) {
            onLog("[!] 无法从该镜像推出 profile，换成本机实际的 boot 再试")
            return 1
        }
        onLog("[*] profile ready: ${constants.release}")

        val cveScheme = if (scheme == Scheme.CVE_99235) CveScheme.CVE_99235 else CveScheme.CVE_99491
        val kmi = CveKmi.forRelease(constants.release)
        if (kmi == null) {
            onLog("[!] 内核 ${constants.release} 不在已知 KMI 基线里，拒绝猜测")
            return 1
        }
        if (!kmi.supported) {
            onLog("[!] KMI ${kmi.value} 没有内置模块基线，当前版本只支持 android12-5.10 / android13-5.15")
            return 1
        }
        if (!cveScheme.supportedOn(kmi)) {
            onLog("[!] ${cveScheme.label} 在 ${kmi.value} 上不可用（5.10 缺 hist 指针语法）")
            return 1
        }
        val cveManager = CveManager.entries.firstOrNull { it.packageName == manager.packageName }
        if (cveManager == null) {
            onLog("[!] ${manager.label} 不在 99491/99235 的 late-load 管理器列表里，这两套方案只支持 KernelSU 系")
            return 1
        }

        val executor = CveExecutor(context)
        val session = try {
            executor.prepare(constants, null, null, cveScheme) { onLog(it) }
        } catch (e: Exception) {
            onLog("[!] 部署失败: ${e.message}")
            return 1
        }
        onLog("[*] deployed: ${session.binPath}")
        onLog("[*] manager=${cveManager.label} kmi=${kmi.value} scheme=${cveScheme.label}")

        val outcome = try {
            executor.execute(session, kmi, cveManager) { onLog(it) }
        } catch (e: Exception) {
            onLog("[!] 执行失败: ${e.message}")
            return 1
        }
        outcome.output.lineSequence().filter { it.isNotBlank() }.forEach { onLog("[exp] $it") }
        onLog("[*] payload exit=${outcome.code}")

        val verification = executor.awaitRoot(cveManager)
        onLog(
            "[*] 模块在 /proc/modules=${verification.moduleLive} · su 可用=${verification.rootOk} " +
                "· ksud=${verification.ksudReady} · ${verification.detail}",
        )
        return when {
            verification.rootOk == true -> 0
            verification.moduleLive == true -> 3
            else -> 2
        }
    }
}
