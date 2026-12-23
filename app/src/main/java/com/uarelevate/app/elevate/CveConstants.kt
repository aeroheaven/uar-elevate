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
 * Kernel constants for one build, derived from a boot image. The app writes
 * [toProfileJson] next to the universal exploit binary at run time, so a
 * payload rebuild is not needed when moving to another kernel.
 */
@Immutable
data class CveConstants(
    val release: String,
    val uhidWorker: Long,
    val evdevEvents: Long,
    val evdevEventsJt: Long,
    val selinuxBlobSizes: Long,
    val selinuxState: Long,
    val kptrRestrict: Long,
    val credSiteLow21: Long,
    val blobSiteLow21: Long,
    val avcSiteLow21: Long,
    val structs: CveStructOffsets = CveStructOffsets.UPSTREAM_5_15,
    /** offsetof(struct tracepoint, funcs) from the image's BTF; 0 = unknown. */
    val vrFuncsOff: Int = 0,
    /** Static address of the tracepoint vr.ko watches.  5.15 profiles leave
     *  this 0 and the payload falls back to __tracepoint_sys_exit; 5.10 uses
     *  __tracepoint_initcall_finish. */
    val vrTracepoint: Long = 0,
    /** offset of vr's detect() in module text; 0 disables the stage.
     *  Defaults to the offset verified on the 5.15 vendor modules. */
    val vrDetectOff: Int = 0x2ecc,
    /** offset of vr's credential deep check (.text); 0 keeps it unpatched.
     *  0x9fc is the function verified on 5.15.197 that compares
     *  cred->user+0x50 with uid and rejects caps above bit 40. */
    val vrCredOff: Int = 0,
    /** offsetof(struct module, core_layout.base) from the image's BTF; 0 lets
     *  the payload read /proc/modules (needs kptr_restrict to be 0). */
    val moduleCoreBaseOff: Int = 0,
    /** 镜像内全部全局符号（约 3.5 万条）。vrpatch/hdpatch 的导入符号与
     *  官方 ksud late-load 失败时的内嵌 kernelsu.ko 都共用这张表。 */
    val relinkSymbols: Map<String, Long> = emptyMap(),
    /** 可选：CVE-2026-99235 引擎要的符号与栈回溯锚点；同一份 profile 里
     *  的 `ek99235` 组，缺省表示该内核只能用 99491 方案。 */
    val engine: CveEngineProfile? = null,
    /** 可选厂商模块加载闸门（iQOO Neo9）：kprobe_table、被监控的
     * load_module 以及 module_notify_list。三者任一为 0 时该阶段关闭。 */
    val gateKprobeTable: Long = 0,
    val gateLoadModule: Long = 0,
    val gateModuleNotifyList: Long = 0,
    /** 可选覆盖：kprobe 桶号位数（默认 6）与 notifier 清零偏移（默认 0x40）。 */
    val gateKprobeHashBits: Int = 0,
    val gateNotifyZeroOff: Long = 0,
    /** hooks_defend 中恢复 kptr_restrict 的存储点：模块内偏移 +
     *  两条期望指令指纹。hdStoreOff 为 0 时整个 hdpatch 阶段关闭。 */
    val hdStoreOff: Long = 0,
    val hdOff2: Long = 0,
    val hdOff3: Long = 0,
    val hdExpect0: Long = 0,
    val hdExpect1: Long = 0,
    val hdExpect20: Long = 0,
    val hdExpect21: Long = 0,
    val hdExpect30: Long = 0,
    val hdExpect31: Long = 0,
    /** 仅用于 UI 展示的 profile 可以跳过 3.5 万条符号解析；此时禁止再序列化。 */
    val symbolsLoaded: Boolean = true,
) {
    private val profileJsonCache: String by lazy { buildProfileJson() }

    fun toProfileJson(): String = profileJsonCache

    private fun buildProfileJson(): String {
        check(symbolsLoaded) { "profile symbols were not parsed" }
        val kernel = linkedMapOf(
            "release" to release,
            "vermagic" to "$release $VERMAGIC_TAIL",
            "page_size" to "0x${hex(structs.pageSize.toLong())}",
            "site_low_mask" to "0x${hex(structs.siteLowMask.toLong())}",
        )
        val exploit = linkedMapOf(
            "uhid_worker" to "0x${hex(uhidWorker)}",
            "evdev_events" to "0x${hex(evdevEvents)}",
            "evdev_events_jt" to "0x${hex(evdevEventsJt)}",
            "selinux_blob_sizes" to "0x${hex(selinuxBlobSizes)}",
            "selinux_state" to "0x${hex(selinuxState)}",
            "kptr_restrict" to "0x${hex(kptrRestrict)}",
            "cred_site_low21" to "0x${hex(credSiteLow21)}",
            "blob_site_low21" to "0x${hex(blobSiteLow21)}",
            "avc_site_low21" to "0x${hex(avcSiteLow21)}",
        )
        val structs = linkedMapOf(
            "cred_size" to "0x${hex(structs.credSize.toLong())}",
            "cred_uid" to "0x${hex(structs.credUid.toLong())}",
            "cred_euid" to "0x${hex(structs.credEuid.toLong())}",
            "cred_sgid" to "0x${hex(structs.credSgid.toLong())}",
            "cred_fsuid" to "0x${hex(structs.credFsuid.toLong())}",
            "cred_cap_inheritable" to "0x${hex(structs.credCapInheritable.toLong())}",
            "cred_cap_permitted" to "0x${hex(structs.credCapPermitted.toLong())}",
            "cred_cap_effective" to "0x${hex(structs.credCapEffective.toLong())}",
            "cred_cap_bset" to "0x${hex(structs.credCapBset.toLong())}",
            "cred_cap_ambient" to "0x${hex(structs.credCapAmbient.toLong())}",
            "input_evbit" to "0x${hex(structs.inputEvbit.toLong())}",
            "input_swbit" to "0x${hex(structs.inputSwbit.toLong())}",
            "input_sw" to "0x${hex(structs.inputSw.toLong())}",
            "input_event" to "0x${hex(structs.inputEvent.toLong())}",
            "input_grab" to "0x${hex(structs.inputGrab.toLong())}",
            "input_num_vals" to "0x${hex(structs.inputNumVals.toLong())}",
            "input_max_vals" to "0x${hex(structs.inputMaxVals.toLong())}",
            "input_vals" to "0x${hex(structs.inputVals.toLong())}",
            "uhid_waitq" to "0x${hex(structs.uhidWaitq.toLong())}",
            "uhid_worker_index" to "0x${hex(structs.uhidWorkerIndex.toLong())}",
            "avc_node_size" to "0x${hex(structs.avcNodeSize.toLong())}",
            "avc_flags" to "0x${hex(structs.avcFlags.toLong())}",
            "blob_req_min" to "0x${hex(structs.blobReqMin.toLong())}",
            "blob_req_max" to "0x${hex(structs.blobReqMax.toLong())}",
        )
        // 0 keeps the old /proc/modules path for profiles without BTF data.
        if (moduleCoreBaseOff != 0) {
            structs["module_core_base_off"] = "0x${hex(moduleCoreBaseOff.toLong())}"
        }
        // hooks_defend 恢复点与内置 profile 一样放在 structs 组，payload 的
        // 分组解析只识别 kernel/exploit/structs/vr/gate 这几个前缀。
        if (hdStoreOff != 0L) {
            structs["hd_store_off"] = "0x${hex(hdStoreOff)}"
            structs["hd_off2"] = "0x${hex(hdOff2)}"
            structs["hd_off3"] = "0x${hex(hdOff3)}"
            structs["hd_expect0"] = "0x${hex(hdExpect0)}"
            structs["hd_expect1"] = "0x${hex(hdExpect1)}"
            structs["hd_expect20"] = "0x${hex(hdExpect20)}"
            structs["hd_expect21"] = "0x${hex(hdExpect21)}"
            structs["hd_expect30"] = "0x${hex(hdExpect30)}"
            structs["hd_expect31"] = "0x${hex(hdExpect31)}"
        }
        // 0 disables the matching vr stage.
        val vr = linkedMapOf(
            "vr_funcs_off" to "0x${hex(vrFuncsOff.toLong())}",
            "vr_detect_off" to "0x${hex(vrDetectOff.toLong())}",
            "vr_cred_off" to "0x${hex(vrCredOff.toLong())}",
        )
        if (vrTracepoint != 0L) {
            vr["vr_tracepoint"] = "0x${hex(vrTracepoint)}"
        }
        val groups = linkedMapOf<String, Map<String, String>>(
            "kernel" to kernel,
            "exploit" to exploit,
            "structs" to structs,
            "vr" to vr,
        )
        // 只有 Neo9 这类需要拆模块加载闸门的固件才输出 gate 组；只写实际
        // 存在的三个符号，与 extract_profile.py 的输出保持一致。
        if (gateKprobeTable != 0L || gateLoadModule != 0L || gateModuleNotifyList != 0L) {
            val gate = linkedMapOf<String, String>()
            if (gateKprobeTable != 0L) gate["kprobe_table"] = "0x${hex(gateKprobeTable)}"
            if (gateLoadModule != 0L) gate["load_module"] = "0x${hex(gateLoadModule)}"
            if (gateModuleNotifyList != 0L) {
                gate["module_notify_list"] = "0x${hex(gateModuleNotifyList)}"
            }
            groups["gate"] = gate
        }
        // 分组先序列化，完整符号表作为顶层对象追加在最后。
        // 顶层 `schema` 是配置格式版本，位置与 extract_profile.py 的输出一致；
        // 导入时严格比对，不匹配的配置直接拒绝。
        val parts = mutableListOf("  \"schema\": \"$SCHEMA\"")
        parts += groups.entries.map { (name, members) ->
            val body = members.entries.joinToString(",\n") { (k, v) -> "    \"$k\": \"$v\"" }
            "  \"$name\": {\n$body\n  }"
        }
        // 99235 引擎的符号/锚点组与 extract_profile.py 输出保持同样的顺序和
        // 嵌套层级：成员都是对象，所以单独序列化。
        if (engine != null) {
            val symbols = CveEngineProfile.SYMBOLS.joinToString(",\n") { name ->
                "      \"$name\": \"0x${hex(engine.symbols.getValue(name))}\""
            }
            val anchors = CveEngineProfile.ANCHORS.joinToString(",\n") { name ->
                val anchor = engine.anchors.getValue(name)
                "      \"$name\": \"0x${hex(anchor.address)}:0x${hex(anchor.size)}\""
            }
            parts += "  \"${CveEngineProfile.GROUP}\": {\n" +
                "    \"kind\": \"link\",\n" +
                "    \"symbols\": {\n$symbols\n    },\n" +
                "    \"anchors\": {\n$anchors\n    }\n  }"
        }
        if (relinkSymbols.isNotEmpty()) {
            val body = relinkSymbols.toSortedMap().entries.joinToString(",\n") { (name, addr) ->
                "    \"$name\": \"0x${hex(addr)}\""
            }
            parts += "  \"syms\": {\n$body\n  }"
        }
        return parts.joinToString(",\n", "{\n", "\n}\n")
    }

    companion object {
        /**
         * profile 的配置格式版本，与 `extract_profile.py` 的 `PROFILE_SCHEMA`
         * 必须同步；导入时严格比对，不一致的配置不会被接受。
         */
        const val SCHEMA = "1"

        private val SCHEMA_RE = Regex("\"schema\"\\s*:\\s*\"([^\"]*)\"")

        /** 只取顶部的版本号：导入时用它区分「版本不匹配」与「格式损坏」。 */
        fun schemaOf(text: String): String? =
            SCHEMA_RE.find(text)?.groupValues?.get(1)

        /** Everything after the release in this platform's VERMAGIC_STRING. */
        private const val VERMAGIC_TAIL = "SMP preempt mod_unload modversions vivo aarch64"

        private fun hex(value: Long): String = java.lang.Long.toHexString(value)

        /**
         * Linear scanner for the profile format: groups of string pairs plus
         * the flat "syms" object. Regex matching over ~35k symbol lines is
         * very slow on ART, so this walks the text once instead.
         *
         * Returns bare keys (e.g. "release", "cred_size") mapped to values,
         * plus the symbol table.
         */
        private fun scan(
            text: String,
            collectSymbols: Boolean,
        ): Pair<Map<String, String>, Map<String, Long>> {
            val values = HashMap<String, String>()
            val symbols = HashMap<String, Long>(if (collectSymbols) text.length / 64 else 16)
            var i = 0
            val n = text.length

            fun skipWhitespace() {
                while (i < n && text[i].isWhitespace()) i++
            }

            /** Skips one JSON object without allocating any of its keys/values. */
            fun skipObject() {
                if (i >= n || text[i] != '{') return
                var depth = 0
                while (i < n) {
                    when (text[i]) {
                        '"' -> {
                            i++
                            while (i < n && text[i] != '"') {
                                if (text[i] == '\\' && i + 1 < n) i++
                                i++
                            }
                            if (i < n) i++
                        }
                        '{' -> {
                            depth++
                            i++
                        }
                        '}' -> {
                            depth--
                            i++
                            if (depth == 0) return
                        }
                        else -> i++
                    }
                }
            }

            fun readString(): String? {
                skipWhitespace()
                if (i >= n || text[i] != '"') return null
                i++
                val start = i
                while (i < n && text[i] != '"') i++
                if (i >= n) return null
                val textValue = text.substring(start, i)
                i++
                return textValue
            }

            fun parseObject(symbolTable: Boolean, prefix: String = "") {
                skipWhitespace()
                if (i >= n || text[i] != '{') return
                i++
                while (i < n) {
                    skipWhitespace()
                    if (i < n && text[i] == '}') {
                        i++
                        return
                    }
                    val key = readString() ?: return
                    skipWhitespace()
                    if (i >= n || text[i] != ':') return
                    i++
                    skipWhitespace()
                    if (i >= n) return
                    if (text[i] == '{') {
                        if (!collectSymbols && key == "syms") {
                            skipObject()
                        } else {
                            // `ek99235` 组是两层嵌套对象（symbols / anchors），
                            // 用前缀把它的成员与顶层散键区分开。
                            val nested = prefix.isNotEmpty() ||
                                key == CveEngineProfile.GROUP
                            parseObject(
                                symbolTable || key == "syms",
                                if (nested) "$prefix$key." else "",
                            )
                        }
                    } else {
                        val value = readString() ?: return
                        if (symbolTable) {
                            val raw = value.removePrefix("0x").removePrefix("0X")
                            val address = raw.toULongOrNull(16)?.toLong() ?: continue
                            symbols[key] = address
                        } else {
                            values[prefix + key] = value
                        }
                    }
                    skipWhitespace()
                    if (i < n && text[i] == ',') {
                        i++
                        continue
                    }
                    if (i < n && text[i] == '}') {
                        i++
                        return
                    }
                    return
                }
            }

            parseObject(false)
            return values to symbols
        }

        fun parse(text: String, parseSymbols: Boolean = true): CveConstants? {
            val (map, relinkSymbols) = scan(text, parseSymbols)
            // 版本不匹配的配置一律视为不可用：字段可能已改名或含义变化，
            // 宁可报「配置版本不匹配」也不要带着旧字段跑新链路。
            if (map["schema"] != SCHEMA) return null
            fun long(key: String): Long? {
                val raw = map[key]?.removePrefix("0x")?.removePrefix("0X") ?: return null
                // Kernel text addresses (0xffffffc0...) exceed Long.MAX_VALUE;
                // parse them as unsigned so the built-in profile is not dropped.
                return raw.toULongOrNull(16)?.toLong()
            }

            fun int(key: String): Int? = long(key)?.toInt()
            // `ek99235` 组：缺组或缺任一条时返回 null，页面上的 99235 方案
            // 会明确报「该内核的 profile 没有 99235 数据」。
            fun engineGroup(): CveEngineProfile? {
                val group = CveEngineProfile.GROUP
                if (map["$group.kind"] != "link") return null
                val symbols = LinkedHashMap<String, Long>()
                for (name in CveEngineProfile.SYMBOLS) {
                    val raw = map["$group.symbols.$name"]?.removePrefix("0x") ?: return null
                    symbols[name] = raw.toULongOrNull(16)?.toLong() ?: return null
                }
                val anchors = LinkedHashMap<String, CveEngineProfile.Anchor>()
                for (name in CveEngineProfile.ANCHORS) {
                    val parts = map["$group.anchors.$name"]?.split(':') ?: return null
                    if (parts.size != 2) return null
                    val address = parts[0].removePrefix("0x").toULongOrNull(16)?.toLong()
                        ?: return null
                    val size = parts[1].removePrefix("0x").toULongOrNull(16)?.toLong()
                        ?: return null
                    anchors[name] = CveEngineProfile.Anchor(address, size)
                }
                return CveEngineProfile(symbols, anchors)
            }
            val release = map["release"]?.takeIf { it.isNotBlank() } ?: return null
            val structs = CveStructOffsets(
                credSize = int("cred_size") ?: return null,
                credUid = int("cred_uid") ?: return null,
                credEuid = int("cred_euid") ?: return null,
                credSgid = int("cred_sgid") ?: return null,
                credFsuid = int("cred_fsuid") ?: return null,
                credCapInheritable = int("cred_cap_inheritable") ?: return null,
                credCapPermitted = int("cred_cap_permitted") ?: return null,
                credCapEffective = int("cred_cap_effective") ?: return null,
                credCapBset = int("cred_cap_bset") ?: return null,
                credCapAmbient = int("cred_cap_ambient") ?: return null,
                inputEvbit = int("input_evbit") ?: return null,
                inputSwbit = int("input_swbit") ?: return null,
                inputSw = int("input_sw") ?: return null,
                inputEvent = int("input_event") ?: return null,
                inputGrab = int("input_grab") ?: return null,
                inputNumVals = int("input_num_vals") ?: return null,
                inputMaxVals = int("input_max_vals") ?: return null,
                inputVals = int("input_vals") ?: return null,
                uhidWaitq = int("uhid_waitq") ?: return null,
                uhidWorkerIndex = int("uhid_worker_index") ?: return null,
                avcNodeSize = int("avc_node_size") ?: return null,
                avcFlags = int("avc_flags") ?: return null,
                blobReqMin = int("blob_req_min") ?: return null,
                blobReqMax = int("blob_req_max") ?: return null,
                pageSize = int("page_size") ?: return null,
                siteLowMask = int("site_low_mask") ?: return null,
            )
            return CveConstants(
                release = release,
                uhidWorker = long("uhid_worker") ?: return null,
                evdevEvents = long("evdev_events") ?: return null,
                evdevEventsJt = long("evdev_events_jt") ?: return null,
                selinuxBlobSizes = long("selinux_blob_sizes") ?: return null,
                selinuxState = long("selinux_state") ?: return null,
                kptrRestrict = long("kptr_restrict") ?: return null,
                credSiteLow21 = long("cred_site_low21") ?: return null,
                blobSiteLow21 = long("blob_site_low21") ?: return null,
                avcSiteLow21 = long("avc_site_low21") ?: return null,
                structs = structs,
                vrFuncsOff = int("vr_funcs_off") ?: 0,
                vrTracepoint = long("vr_tracepoint") ?: 0,
                vrDetectOff = int("vr_detect_off") ?: 0,
                vrCredOff = int("vr_cred_off") ?: 0,
                moduleCoreBaseOff = int("module_core_base_off") ?: 0,
                relinkSymbols = relinkSymbols,
                engine = engineGroup(),
                gateKprobeTable = long("kprobe_table") ?: 0,
                gateLoadModule = long("load_module") ?: 0,
                gateModuleNotifyList = long("module_notify_list") ?: 0,
                gateKprobeHashBits = int("kprobe_hash_bits") ?: 0,
                gateNotifyZeroOff = long("notify_zero_off") ?: 0,
                hdStoreOff = long("hd_store_off") ?: 0,
                hdOff2 = long("hd_off2") ?: 0,
                hdOff3 = long("hd_off3") ?: 0,
                hdExpect0 = long("hd_expect0") ?: 0,
                hdExpect1 = long("hd_expect1") ?: 0,
                hdExpect20 = long("hd_expect20") ?: 0,
                hdExpect21 = long("hd_expect21") ?: 0,
                hdExpect30 = long("hd_expect30") ?: 0,
                hdExpect31 = long("hd_expect31") ?: 0,
                symbolsLoaded = parseSymbols,
            )
        }
    }
}

@Immutable
data class CveStructOffsets(
    val credSize: Int,
    val credUid: Int,
    val credEuid: Int,
    val credSgid: Int,
    val credFsuid: Int,
    val credCapInheritable: Int,
    val credCapPermitted: Int,
    val credCapEffective: Int,
    val credCapBset: Int,
    val credCapAmbient: Int,
    val inputEvbit: Int,
    val inputSwbit: Int,
    val inputSw: Int,
    val inputEvent: Int,
    val inputGrab: Int,
    val inputNumVals: Int,
    val inputMaxVals: Int,
    val inputVals: Int,
    val uhidWaitq: Int,
    val uhidWorkerIndex: Int,
    val avcNodeSize: Int,
    val avcFlags: Int,
    val blobReqMin: Int,
    val blobReqMax: Int,
    val pageSize: Int,
    val siteLowMask: Int,
) {
    /** Human readable differences against [reference] (5.15 by default). */
    fun differencesFrom(
        reference: CveStructOffsets = UPSTREAM_5_15,
    ): List<String> {
        val out = ArrayList<String>()
        fun check(name: String, actual: Int, expected: Int) {
            if (actual != expected) {
                out += "$name=0x${Integer.toHexString(actual)} (upstream 0x${Integer.toHexString(expected)})"
            }
        }
        check("cred_size", credSize, reference.credSize)
        check("cred_uid", credUid, reference.credUid)
        check("cred_euid", credEuid, reference.credEuid)
        check("cred_sgid", credSgid, reference.credSgid)
        check("cred_fsuid", credFsuid, reference.credFsuid)
        check("cred_cap_inheritable", credCapInheritable, reference.credCapInheritable)
        check("cred_cap_permitted", credCapPermitted, reference.credCapPermitted)
        check("cred_cap_effective", credCapEffective, reference.credCapEffective)
        check("cred_cap_bset", credCapBset, reference.credCapBset)
        check("cred_cap_ambient", credCapAmbient, reference.credCapAmbient)
        check("input_evbit", inputEvbit, reference.inputEvbit)
        check("input_swbit", inputSwbit, reference.inputSwbit)
        check("input_sw", inputSw, reference.inputSw)
        check("input_event", inputEvent, reference.inputEvent)
        check("input_grab", inputGrab, reference.inputGrab)
        check("input_num_vals", inputNumVals, reference.inputNumVals)
        check("input_max_vals", inputMaxVals, reference.inputMaxVals)
        check("input_vals", inputVals, reference.inputVals)
        check("uhid_waitq", uhidWaitq, reference.uhidWaitq)
        check("uhid_worker_index", uhidWorkerIndex, reference.uhidWorkerIndex)
        check("avc_node_size", avcNodeSize, reference.avcNodeSize)
        check("avc_flags", avcFlags, reference.avcFlags)
        check("blob_req_min", blobReqMin, reference.blobReqMin)
        check("blob_req_max", blobReqMax, reference.blobReqMax)
        check("page_size", pageSize, reference.pageSize)
        check("site_low_mask", siteLowMask, reference.siteLowMask)
        return out
    }

    fun differencesFromUpstream(): List<String> = differencesFrom()

    companion object {
        /** Layout the upstream 5.15.178 binary was compiled against. */
        val UPSTREAM_5_15 = CveStructOffsets(
            credSize = 0xb0,
            credUid = 0x4,
            credEuid = 0x14,
            credSgid = 0x10,
            credFsuid = 0x1c,
            credCapInheritable = 0x28,
            credCapPermitted = 0x30,
            credCapEffective = 0x38,
            credCapBset = 0x40,
            credCapAmbient = 0x48,
            inputEvbit = 0x28,
            inputSwbit = 0xc8,
            inputSw = 0x1d0,
            inputEvent = 0x1f0,
            inputGrab = 0x1f8,
            inputNumVals = 0x5f0,
            inputMaxVals = 0x5f4,
            inputVals = 0x5f8,
            uhidWaitq = 0x1170,
            uhidWorkerIndex = 0x8f0,
            avcNodeSize = 0x48,
            avcFlags = 0x1c,
            blobReqMin = 0x18,
            blobReqMax = 0x20,
            pageSize = 0x1000,
            siteLowMask = 0x1fffff,
        )

        /** Layout measured from the 5.10.246 android12-9 Image (no BTF). */
        val UPSTREAM_5_10 = CveStructOffsets(
            credSize = 0xb0,
            credUid = 0x4,
            credEuid = 0x14,
            credSgid = 0x10,
            credFsuid = 0x1c,
            credCapInheritable = 0x28,
            credCapPermitted = 0x30,
            credCapEffective = 0x38,
            credCapBset = 0x40,
            credCapAmbient = 0x48,
            inputEvbit = 0x28,
            inputSwbit = 0xc8,
            inputSw = 0x1d0,
            inputEvent = 0x1f0,
            inputGrab = 0x1f8,
            inputNumVals = 0x5e0,
            inputMaxVals = 0x5e4,
            inputVals = 0x5e8,
            uhidWaitq = 0x1170,
            uhidWorkerIndex = 0x8f0,
            avcNodeSize = 0x48,
            avcFlags = 0x1c,
            blobReqMin = 0x18,
            blobReqMax = 0x20,
            pageSize = 0x1000,
            siteLowMask = 0x1fffff,
        )
    }
}

