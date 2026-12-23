package com.uarelevate.app.elevate

import com.uarelevate.app.boot.Bin
import com.uarelevate.app.boot.ByteSearch
import com.uarelevate.app.boot.BtfParser
import com.uarelevate.app.boot.KallsymsParser
import com.uarelevate.app.boot.BootImage
import com.uarelevate.app.boot.BootImageLoader
import com.uarelevate.app.boot.VendorBootParser

import androidx.compose.runtime.Immutable

/**
 * CVE-2026-99235 引擎（tracefs hist UAF）需要的链接时地址，来自 profile 的
 * `ek99235` 组。引擎本身是与内核无关的静态二进制：运行时由 App 把这一组渲染
 * 成它自己的文本配置（kind=link），设备上 `mkprofile auto` 再把本次开机的
 * KASLR slide 加回去。
 *
 * 与 99491 共用同一份 profile，因此一个 `<release>.json` 同时服务两套方案。
 */
@Immutable
data class CveEngineProfile(
    val symbols: Map<String, Long>,
    val anchors: Map<String, Anchor>,
) {
    /** 一个栈回溯锚点：[address] 是链接时地址，[size] 是函数长度。 */
    @Immutable
    data class Anchor(val address: Long, val size: Long)

    /** 渲染成引擎的 profile 文本；键顺序固定为 [SYMBOLS] / [ANCHORS]。 */
    fun toProfileText(release: String): String = buildString {
        append("kind=link\n")
        append("release=").append(release).append('\n')
        for (name in SYMBOLS) {
            append(name).append("=0x")
                .append(java.lang.Long.toHexString(symbols.getValue(name)))
                .append('\n')
        }
        ANCHORS.forEachIndexed { index, name ->
            val anchor = anchors.getValue(name)
            append("anchor.").append(index).append("=0x")
                .append(java.lang.Long.toHexString(anchor.address))
                .append(":0x").append(java.lang.Long.toHexString(anchor.size))
                .append('\n')
        }
    }

    companion object {
        /** profile 里的分组名。 */
        const val GROUP = "ek99235"

        /** 与上游 99235 引擎（`ek99235_515.c`，源码未随本仓库分发）的 SYM_NAME[] 顺序一致。 */
        val SYMBOLS = listOf(
            "trace_event_reg",
            "trace_event_reg.cfi_jt",
            "global_trace",
            "named_triggers",
            "trigger_hist_cmd",
            "init_task",
            "ok_to_free_tracepoints",
            "selinux_state",
        )

        /** 与同一个上游引擎的 ANCH[] 顺序一致。 */
        val ANCHORS = listOf(
            "add_mm_rss_vec",
            "zap_pte_range",
            "unmap_page_range",
            "unmap_vmas",
            "unmap_region",
            "__do_munmap",
            "__vm_munmap",
            "__arm64_sys_munmap",
            "invoke_syscall",
            "el0_svc_common",
            "do_el0_svc",
            "el0_svc",
            "el0t_64_sync_handler",
            "el0t_64_sync",
        )

        /**
         * 5.10 用 5.11 之前的 arm64 异常入口名，且没有 invoke_syscall（syscall
         * 分发内联进 do_el0_svc）。JSON 键仍用 [ANCHORS] 标准名，只在实际
         * 查 kallsyms 时映射到 5.10 符号，与 extract_profile.py 保持一致。
         */
        val ANCHOR_ALIASES_5_10 = mapOf(
            "invoke_syscall" to "do_el0_svc",
            "el0t_64_sync_handler" to "el0_sync_handler",
            "el0t_64_sync" to "el0_sync",
        )

        /**
         * 从镜像 kallsyms 生成整组：函数大小取下一个更大符号地址之差，与
         * extract_profile.py 的算法一致。缺任一符号时返回 null（该内核只能
         * 跑 99491 方案）。[is510] 时按 5.10 的入口名解析缺失锚点。
         */
        fun fromSymbols(syms: Map<String, Long>, is510: Boolean = false): CveEngineProfile? {
            val symbols = LinkedHashMap<String, Long>()
            for (name in SYMBOLS) symbols[name] = syms[name] ?: return null
            val addresses = syms.values.distinct().sorted()
            val anchors = LinkedHashMap<String, Anchor>()
            for (name in ANCHORS) {
                val symName = if (is510) ANCHOR_ALIASES_5_10[name] ?: name else name
                val address = syms[symName] ?: return null
                var i = addresses.binarySearch(address)
                i = if (i >= 0) i + 1 else -(i + 1)
                while (i < addresses.size && addresses[i] <= address) i++
                val delta = if (i < addresses.size) addresses[i] - address else 0L
                anchors[name] = Anchor(
                    address = address,
                    size = if (delta in 1..0x4000) delta else 0x400,
                )
            }
            return CveEngineProfile(symbols, anchors)
        }
    }
}
