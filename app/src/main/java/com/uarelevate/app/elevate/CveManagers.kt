package com.uarelevate.app.elevate

import com.uarelevate.app.boot.Bin
import com.uarelevate.app.boot.ByteSearch
import com.uarelevate.app.boot.BtfParser
import com.uarelevate.app.boot.KallsymsParser
import com.uarelevate.app.boot.BootImage
import com.uarelevate.app.boot.BootImageLoader
import com.uarelevate.app.boot.VendorBootParser

/**
 * Manager whose userspace loader performs the handoff.  All supported
 * managers use ksud and reuse the KMI module embedded in it.
 */
enum class CveManager(
    val value: String,
    val packageName: String,
    val label: String,
    /** Name the loaded module appears under in /proc/modules. */
    val moduleName: String = "kernelsu",
) {
    KERNELSU("kernelsu", "me.weishu.kernelsu", "KernelSU"),
    KERNELSU_NEXT("kernelsu_next", "com.rifsxd.ksunext", "KernelSU Next"),
    BAKASU("bakasu", "com.resukisu.resukisu", "BakaSU"),
    SUKISU_NOVA("sukisu_nova", "com.sukisu.nova", "SukiSU Nova"),
    SUKISU_ULTRA("sukisu_ultra", "com.sukisu.ultra", "SukiSU Ultra"),
    FINASU("finasu", "me.yuki.fina", "FinaSU"),
    SEVENK("sevenk", "com.sevenk.core", "7kimisu"),
    ;

    companion object {
        val DEFAULT = KERNELSU

        fun from(value: String): CveManager =
            entries.firstOrNull { it.value == value } ?: DEFAULT
    }
}

/**
 * 提权方案。两套引擎都只负责拿到一组 root 等价凭据并打开 permissive 窗口，
 * KernelSU 的暂存与加载统一由 99491 payload 的 `ksu` 入口完成（99235 引擎在
 * 提权后用 `exec` 把控制权交给它）。
 */
enum class CveScheme(val value: String, val label: String) {
    CVE_99491("cve99491", "CVE-2026-99491"),
    CVE_99235("cve99235", "CVE-2026-99235"),
    ;

    /**
     * 99235 的任意读原语靠 hist 变量（`hist:...:p0=<addr>`）把内核地址送进去，
     * 该语法只有 5.15 内核支持；5.10 上写入直接被拒，kr64 全部失败，所以只在
     * 5.15 暴露。
     */
    fun supportedOn(kmi: CveKmi): Boolean = when (this) {
        CVE_99491 -> true
        CVE_99235 -> kmi != CveKmi.ANDROID12_5_10
    }

    companion object {
        val DEFAULT = CVE_99491

        fun from(value: String): CveScheme =
            entries.firstOrNull { it.value == value } ?: DEFAULT

        fun availableFor(kmi: CveKmi): List<CveScheme> = entries.filter { it.supportedOn(kmi) }
    }
}

/** GKI baseline of the device; selects the module used by the KSU stage.
 *  The page selection is authoritative: loading a profile never switches it
 *  behind the user's back. */
enum class CveKmi(val value: String) {
    ANDROID12_5_10("android12-5.10"),
    ANDROID13_5_10("android13-5.10"),
    ANDROID13_5_15("android13-5.15"),
    ANDROID14_5_15("android14-5.15"),
    ANDROID14_6_1("android14-6.1"),
    ANDROID15_6_6("android15-6.6"),
    ANDROID16_6_12("android16-6.12"),
    ANDROID17_6_18("android17-6.18"),
    ;

    /**
     * Only the baselines covered by the built-in profiles:
     * 5.10.x -> android12-5.10, 5.15.x -> android13-5.15.  The other entries
     * stay in the dropdown for future use, but running with them is rejected.
     */
    val supported: Boolean
        get() = this == ANDROID12_5_10 || this == ANDROID13_5_15

    companion object {
        val DEFAULT = ANDROID13_5_15

        /** 按运行内核 release 推导 KMI：5.10.x -> android12-5.10，
         *  5.15.x -> android13-5.15。其它版本返回 null，保持当前选择。 */
        fun forRelease(release: String): CveKmi? = when {
            release.startsWith("5.10.") -> ANDROID12_5_10
            release.startsWith("5.15.") -> ANDROID13_5_15
            else -> null
        }

        fun from(value: String): CveKmi =
            entries.firstOrNull { it.value == value } ?: DEFAULT
    }
}

