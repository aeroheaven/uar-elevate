package com.uarelevate.app

/**
 * Root manager the user picks by hand. Nothing is auto-selected and nothing is
 * switched behind the user's back: the selection decides which activation
 * path the tool uses once the exploit returned a root shell.
 *
 * [Mode.LATE_LOAD] managers ship `ksud`, which loads its embedded KMI module
 * into the running kernel. [Mode.BOOT_PATCH] managers own the boot image, so
 * they cannot be attached to a live kernel - the tool only reports the state
 * and prints the flashing instructions.
 */
enum class RootManager(
    val label: String,
    val packageName: String,
    val mode: Mode,
    /** Name the module appears under in /proc/modules, empty when unused. */
    val moduleName: String = "kernelsu",
) {
    KERNELSU("KernelSU", "me.weishu.kernelsu", Mode.LATE_LOAD),
    KERNELSU_NEXT("KernelSU Next", "com.rifsxd.ksunext", Mode.LATE_LOAD),
    BAKASU("BakaSU", "com.resukisu.resukisu", Mode.LATE_LOAD),
    SUKISU_ULTRA("SukiSU Ultra", "com.sukisu.ultra", Mode.LATE_LOAD),
    SUKISU_NOVA("SukiSU Nova", "com.sukisu.nova", Mode.LATE_LOAD),
    FINASU("FinaSU", "me.yuki.fina", Mode.LATE_LOAD),
    SEVENK("7kimisu", "com.sevenk.core", Mode.LATE_LOAD),
    APATCH("APatch", "me.bmax.apatch", Mode.BOOT_PATCH, ""),
    MAGISK("Magisk", "com.topjohnwu.magisk", Mode.BOOT_PATCH, "magisk"),
    ;

    enum class Mode { LATE_LOAD, BOOT_PATCH }

    val description: String
        get() = when (mode) {
            Mode.LATE_LOAD -> "提权后由 ksud late-load 载入内核模块"
            Mode.BOOT_PATCH -> "需要已修补的 boot 镜像，无法在运行中接入"
        }

    companion object {
        val DEFAULT = KERNELSU

        fun from(value: String): RootManager =
            entries.firstOrNull { it.name == value } ?: DEFAULT

        fun packageList(): List<String> = entries.map { it.packageName }
    }
}
