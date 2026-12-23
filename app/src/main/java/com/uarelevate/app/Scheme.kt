package com.uarelevate.app

/** Escalation engine the user picks. Nothing is chosen automatically. */
enum class Scheme(
    val label: String,
    /** Short kernel-side description shown under the label. */
    val detail: String,
) {
    UAR_143204(
        "CVE-2026-143204",
        "UAR / TCP 乱序队列竞态，参数由 boot 镜像现场解析",
    ),
    CVE_99491(
        "CVE-2026-99491",
        "uhid UAF，profile 由 boot 镜像离线推导（kallsyms + BTF）",
    ),
    CVE_99235(
        "CVE-2026-99235",
        "evdev 引擎，仅 5.15；提权后把控制权交给 99491 payload 的 ksu 入口",
    ),
    ;

    companion object {
        val DEFAULT = UAR_143204
    }
}
