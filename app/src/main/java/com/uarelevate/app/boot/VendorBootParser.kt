package com.uarelevate.app.boot

import java.io.ByteArrayInputStream
import java.io.IOException
import java.util.zip.GZIPInputStream

/**
 * Extracts `hooks_defend.ko` and `vr.ko` from a vendor_boot image.
 *
 *  - hooks_defend.ko: locates the three `str w0,[x8]; b` restore stores
 *    (`gate` and `hd_*` fields).
 *  - vr.ko: locates detect() and the cred check by their entry-point
 *    instruction pairs (`vr_detect_off` / `vr_cred_off`). The vendor module
 *    has its symbol names stripped, so only the entry bytes can be matched.
 *
 * This is the on-device port of the PC generator
 * (`extract_profile.py --vendor-boot`), so both paths emit the same fields.
 * A stage is left null when its module or fingerprint is missing; a null vr
 * offset disables vrpatch.
 *
 * The vendor ramdisk of this platform is a legacy LZ4 frame
 * (`02 21 4c 18`); gzip is accepted too. lz4-frame and zstd need external
 * decoders and are reported as unsupported instead of guessed.
 */
internal object VendorBootParser {

    data class HdSite(val off: Long, val insn0: Long, val insn1: Long)

    data class Modules(
        val hdSites: List<HdSite>?,
        val vrDetectOff: Int?,
        val vrCredOff: Int?,
    )

    private const val MAX_RAMDISK = 512L shl 20

    fun findModules(file: java.io.File, log: (String) -> Unit): Modules {
        // Only the vendor ramdisk slice is read: vendor_boot.img itself is
        // ~128 MB and the app heap must not hold it just to reach the kos.
        val ram = java.io.RandomAccessFile(file, "r").use { raf ->
            val header = ByteArray(32)
            if (raf.read(header) != header.size || !hasMagic(header, 0, "VNDRBOOT")) {
                log("[hd] not a vendor_boot image; hd/gate stages left off")
                log("[vr] not a vendor_boot image; vrpatch stays off")
                return Modules(null, null, null)
            }
            val page = Bin.u32(header, 12).let { if (it == 0) 4096 else it }
            val size = Bin.u32(header, 24).toLong() and 0xFFFFFFFFL
            if (page < 0 || size <= 0 || size > MAX_RAMDISK ||
                page.toLong() + size > raf.length()
            ) {
                log("[hd] vendor_ramdisk bounds invalid; hd/gate stages left off")
                log("[vr] vendor_ramdisk bounds invalid; vrpatch stays off")
                return Modules(null, null, null)
            }
            ByteArray(size.toInt()).also {
                raf.seek(page.toLong())
                raf.readFully(it)
            }
        }
        // The unpacked ramdisk can exceed 100 MB, more than the app heap allows.
        // Scan the decompressed stream incrementally so only the target cpio
        // entries are ever held in memory.
        val finder = CpioFinder(setOf("hooks_defend.ko", "vr.ko"))
        when {
            hasMagic(ram, 0, "\u001f\u008b") ->
                GZIPInputStream(ByteArrayInputStream(ram)).use { stream ->
                    val buf = ByteArray(64 * 1024)
                    while (!finder.done) {
                        val n = stream.read(buf)
                        if (n <= 0) break
                        finder.feed(buf, 0, n)
                    }
                }
            hasMagic(ram, 0, "\u0002\u0021\u004c\u0018") -> lz4Legacy(ram) { block, len ->
                finder.feed(block, 0, len)
                !finder.done
            }
            else -> {
                log("[hd] unsupported ramdisk compression; hd/gate stages left off")
                log("[vr] unsupported ramdisk compression; vrpatch stays off")
                return Modules(null, null, null)
            }
        }

        var sites: List<HdSite>? = null
        val hdKo = finder.modules["hooks_defend.ko"]
        if (hdKo == null) {
            log("[hd] hooks_defend.ko not found in the vendor ramdisk; hd/gate stages left off")
        } else {
            val found = try {
                elfSites(hdKo)
            } catch (e: IOException) {
                log("[hd] ${e.message}; hd stage off")
                emptyList()
            }
            if (found.size == 3) {
                sites = found
            } else if (found.isNotEmpty()) {
                log("[hd] expected 3 restore stores, found ${found.size}; hd stage off")
            }
        }

        var detect: Int? = null
        var cred: Int? = null
        val vrKo = finder.modules["vr.ko"]
        if (vrKo == null) {
            log("[vr] vr.ko not found in the vendor ramdisk; vrpatch stays off")
        } else {
            try {
                val offs = elfVrOffsets(vrKo)
                detect = offs.first
                cred = offs.second
                log(
                    "[vr] vr.ko detect=0x${Integer.toHexString(offs.first)} " +
                        "cred=0x${Integer.toHexString(offs.second)}",
                )
            } catch (e: IOException) {
                log("[vr] ${e.message}; vrpatch stays off")
            }
        }
        return Modules(sites, detect, cred)
    }

    /**
     * Streaming newc-cpio scanner. Only the requested basenames are buffered;
     * everything else is skipped so a 100 MB+ ramdisk never lands on the heap.
     */
    private class CpioFinder(private val wanted: Set<String>) {
        val modules = LinkedHashMap<String, ByteArray>()

        val done: Boolean
            get() = modules.size == wanted.size

        private var data = ByteArray(0)
        private var start = 0
        private var end = 0

        private var state = SEARCH
        private var skipLeft = 0L
        private var dataPad = 0
        private var collectLeft = 0L
        private var collectPos = 0
        private var koBuf: ByteArray? = null
        private var collectName: String? = null

        private val size: Int
            get() = end - start

        fun feed(src: ByteArray, off: Int, n: Int) {
            if (done || n <= 0) return
            append(src, off, n)
            drain()
        }

        private fun append(src: ByteArray, off: Int, n: Int) {
            if (end + n > data.size) {
                val live = end - start
                val need = live + n
                if (need <= data.size) {
                    System.arraycopy(data, start, data, 0, live)
                } else {
                    val grown = ByteArray(maxOf(need, maxOf(data.size * 2, 64 * 1024)))
                    System.arraycopy(data, start, grown, 0, live)
                    data = grown
                }
                start = 0
                end = live
            }
            System.arraycopy(src, off, data, end, n)
            end += n
        }

        private fun drop(n: Int) {
            start += n
            if (start >= end) {
                start = 0
                end = 0
            }
        }

        private fun byteAt(i: Int): Int = data[start + i].toInt() and 0xFF

        private fun drain() {
            while (!done) {
                when (state) {
                    SEARCH -> {
                        if (size < 6) return
                        var idx = -1
                        for (i in 0..size - 6) {
                            if (byteAt(i) == '0'.code &&
                                byteAt(i + 1) == '7'.code &&
                                byteAt(i + 2) == '0'.code &&
                                byteAt(i + 3) == '7'.code &&
                                byteAt(i + 4) == '0'.code &&
                                (byteAt(i + 5) == '1'.code || byteAt(i + 5) == '2'.code)
                            ) {
                                idx = i
                                break
                            }
                        }
                        if (idx < 0) {
                            if (size > 5) drop(size - 5)
                            return
                        }
                        if (idx > 0) drop(idx)
                        state = HEADER
                    }
                    HEADER -> {
                        if (size < 110) return
                        val fileSize = field(6)
                        val nameSize = field(11).toInt()
                        if (fileSize < 0 || nameSize <= 0 || nameSize > MAX_NAME) {
                            // False magic inside binary data: resume the search.
                            drop(1)
                            state = SEARCH
                            continue
                        }
                        if (size < 110 + nameSize) return
                        val target = targetName(nameSize)
                        val dataStart = (110 + nameSize + 3) and 3.inv()
                        if (size < dataStart) return
                        drop(dataStart)
                        dataPad = ((4 - (fileSize % 4).toInt()) % 4)
                        if (target != null && fileSize <= MAX_KO) {
                            collectName = target
                            koBuf = ByteArray(fileSize.toInt())
                            collectPos = 0
                            collectLeft = fileSize
                            state = COLLECT
                        } else {
                            skipLeft = fileSize + dataPad
                            state = SKIP
                        }
                    }
                    SKIP -> {
                        if (skipLeft == 0L) {
                            state = SEARCH
                            continue
                        }
                        if (size == 0) return
                        val n = minOf(size.toLong(), skipLeft).toInt()
                        drop(n)
                        skipLeft -= n
                    }
                    COLLECT -> {
                        if (collectLeft == 0L) {
                            val name = collectName
                            val buf = koBuf
                            if (name != null && buf != null) modules.putIfAbsent(name, buf)
                            collectName = null
                            koBuf = null
                            // Consume the 4-byte alignment padding before
                            // resuming the cpio header search.
                            skipLeft = dataPad.toLong()
                            state = SKIP
                            continue
                        }
                        if (size == 0) return
                        val buf = koBuf ?: return
                        val n = minOf(size.toLong(), collectLeft).toInt()
                        System.arraycopy(data, start, buf, collectPos, n)
                        drop(n)
                        collectPos += n
                        collectLeft -= n
                    }
                }
            }
        }

        private fun field(i: Int): Long {
            var v = 0L
            val at = 6 + i * 8
            for (k in 0 until 8) {
                val c = byteAt(at + k)
                val d = when {
                    c in '0'.code..'9'.code -> c - '0'.code
                    c in 'a'.code..'f'.code -> c - 'a'.code + 10
                    c in 'A'.code..'F'.code -> c - 'A'.code + 10
                    else -> -1
                }
                if (d < 0) return -1
                v = (v shl 4) or d.toLong()
            }
            return v
        }

        private fun targetName(nameSize: Int): String? {
            var n = nameSize
            while (n > 0 && byteAt(110 + n - 1) == 0) n--
            for (name in wanted) {
                if (n < name.length) continue
                val at = 110 + n - name.length
                if (at > 110 && byteAt(at - 1) != '/'.code) continue
                var match = true
                for (k in name.indices) {
                    if (byteAt(at + k) != (name[k].code and 0xFF)) {
                        match = false
                        break
                    }
                }
                if (match) return name
            }
            return null
        }

        private companion object {
            const val SEARCH = 0
            const val HEADER = 1
            const val SKIP = 2
            const val COLLECT = 3
            const val MAX_NAME = 4096
            const val MAX_KO = 32L shl 20
        }
    }

    private data class Section(
        val nameIndex: Int,
        val type: Int,
        val off: Long,
        val size: Long,
        val info: Int,
        val entsize: Long,
        var name: String = "",
    )

    private fun elfSections(
        ko: ByteArray,
        label: String,
    ): Pair<ArrayList<Section>, Map<String, Int>> {
        if (ko.size < 0x40 || !hasMagic(ko, 0, "\u007fELF") ||
            ko[4].toInt() != 2 || ko[5].toInt() != 1
        ) {
            throw IOException("$label is not a 64-bit little-endian ELF")
        }
        val shoff = Bin.u64(ko, 0x28)
        val shentsize = Bin.u16(ko, 0x3A)
        val shnum = Bin.u16(ko, 0x3C)
        val shstr = Bin.u16(ko, 0x3E)
        if (shoff < 0 || shentsize <= 0 || shnum <= 0 || shstr >= shnum) {
            throw IOException("$label section table is invalid")
        }
        val secs = ArrayList<Section>(shnum)
        for (i in 0 until shnum) {
            val o = (shoff + i.toLong() * shentsize).toInt()
            if (o < 0 || o + 64 > ko.size) throw IOException("$label section table is truncated")
            secs += Section(
                nameIndex = Bin.u32(ko, o),
                type = Bin.u32(ko, o + 4),
                off = Bin.u64(ko, o + 0x18),
                size = Bin.u64(ko, o + 0x20),
                info = Bin.u32(ko, o + 0x2C),
                entsize = Bin.u64(ko, o + 0x38),
            )
        }
        val names = secs[shstr]
        if (names.off < 0 || names.size < 0 || names.off + names.size > ko.size) {
            throw IOException("$label section names are truncated")
        }
        val namesBlob = ko.copyOfRange(names.off.toInt(), (names.off + names.size).toInt())
        secs.forEach { s ->
            if (s.nameIndex < 0 || s.nameIndex >= namesBlob.size) return@forEach
            var end = s.nameIndex
            while (end < namesBlob.size && namesBlob[end].toInt() != 0) end++
            s.name = String(namesBlob, s.nameIndex, end - s.nameIndex, Charsets.ISO_8859_1)
        }
        val index = HashMap<String, Int>()
        secs.forEachIndexed { i, s -> index.putIfAbsent(s.name, i) }
        return secs to index
    }

    private fun elfSites(ko: ByteArray): List<HdSite> {
        val (secs, index) = elfSections(ko, "hooks_defend.ko")
        val textIndex = index[".text"] ?: throw IOException("hooks_defend.ko has no .text section")
        val text = secs[textIndex]
        if (text.off < 0 || text.size < 8 || text.off + text.size > ko.size) {
            throw IOException("hooks_defend.ko .text is truncated")
        }

        val syms = ArrayList<Pair<String, Int>>()
        val symtab = index[".symtab"]
        val strtab = index[".strtab"]
        if (symtab != null && strtab != null) {
            val st = secs[symtab]
            val ss = secs[strtab]
            if (ss.off >= 0 && ss.size >= 0 && ss.off + ss.size <= ko.size) {
                val blob = ko.copyOfRange(ss.off.toInt(), (ss.off + ss.size).toInt())
                val entsize = if (st.entsize > 0) st.entsize.toInt() else 24
                val count = (st.size / entsize).toInt()
                for (i in 0 until count) {
                    val o = (st.off + i.toLong() * entsize).toInt()
                    if (o < 0 || o + 8 > ko.size) break
                    val n = Bin.u32(ko, o)
                    if (n < 0 || n >= blob.size) {
                        syms += "" to 0
                        continue
                    }
                    var end = n
                    while (end < blob.size && blob[end].toInt() != 0) end++
                    syms += String(blob, n, end - n, Charsets.ISO_8859_1) to Bin.u16(ko, o + 6)
                }
            }
        }

        // Every ADRP relocation addend is the target's offset from the section
        // start; the matching ADD may not be adjacent, so pair by reloc only.
        val refs = ArrayList<Triple<Long, Int, Long>>()
        for (s in secs) {
            if (s.type != 4 || s.info != textIndex) continue
            if (s.off < 0 || s.size < 0 || s.off + s.size > ko.size) continue
            val count = (s.size / 24).toInt()
            for (i in 0 until count) {
                val o = (s.off + i.toLong() * 24).toInt()
                if (o + 24 > ko.size) break
                val ro = Bin.u64(ko, o)
                val ri = Bin.u64(ko, o + 8)
                val ra = Bin.u64(ko, o + 16)
                if ((ri and 0xFFFFFFFFL) != 275L) continue
                val sym = (ri ushr 32).toInt()
                if (sym < 0 || sym >= syms.size) continue
                refs += Triple(ro, syms[sym].second, ra)
            }
        }

        val hits = ArrayList<Long>()
        var off = 0L
        while (off + 8 <= text.size) {
            val at = (text.off + off).toInt()
            val w0 = Bin.u32(ko, at).toLong() and 0xFFFFFFFFL
            val w1 = Bin.u32(ko, at + 4).toLong() and 0xFFFFFFFFL
            if (w0 == 0xB9000100L && (w1 and 0xFC000000L) == 0x14000000L) hits += off
            off += 4
        }
        if (hits.isEmpty()) throw IOException("no `str w0,[x8]; b` restore store in hooks_defend.ko")

        val rodataIndex = index[".rodata"]
        val rodata = rodataIndex?.let { secs[it] }
        fun anchor(site: Long): String {
            if (rodata == null || rodata.off < 0 || rodata.size < 0) return ""
            var bestOff: Long? = null
            var bestAddr = 0L
            for ((ro, shndx, addr) in refs) {
                if (shndx != rodataIndex) continue
                val delta = site - ro
                if (delta < 0 || delta > 0x400) continue
                if (bestOff == null || ro > bestOff) {
                    bestOff = ro
                    bestAddr = addr
                }
            }
            if (bestOff == null || java.lang.Long.compareUnsigned(bestAddr, rodata.size) >= 0) return ""
            val at = (rodata.off + bestAddr).toInt()
            if (at < 0 || at >= ko.size) return ""
            var end = at
            while (end < ko.size && ko[end].toInt() != 0) end++
            return String(ko, at, end - at, Charsets.ISO_8859_1)
        }

        val primary = hits.firstOrNull { "phmdop" in anchor(it) }
        val ordered = ArrayList<Long>(hits.size)
        if (primary != null) ordered += primary
        hits.filter { it != primary }.sorted().forEach { ordered += it }
        return ordered.map { site ->
            val at = (text.off + site).toInt()
            HdSite(
                off = site,
                insn0 = Bin.u32(ko, at).toLong() and 0xFFFFFFFFL,
                insn1 = Bin.u32(ko, at + 4).toLong() and 0xFFFFFFFFL,
            )
        }
    }

    /**
     * Locates vr.ko's detect() and cred-check entry points. The module's
     * symbol names are stripped, so match the fixed instruction pairs:
     * `paciasp; sub sp, sp, #0xd0` and `bti c; mov x8, x0`.
     */
    private fun elfVrOffsets(ko: ByteArray): Pair<Int, Int> {
        val (secs, index) = elfSections(ko, "vr.ko")
        val textIndex = index[".text"] ?: throw IOException("vr.ko has no .text section")
        val text = secs[textIndex]
        if (text.off < 0 || text.size < 8 || text.off + text.size > ko.size) {
            throw IOException("vr.ko .text is truncated")
        }
        var detect = -1
        var cred = -1
        var detectDup = false
        var credDup = false
        var off = 0L
        while (off + 8 <= text.size) {
            val at = (text.off + off).toInt()
            val w0 = Bin.u32(ko, at).toLong() and 0xFFFFFFFFL
            val w1 = Bin.u32(ko, at + 4).toLong() and 0xFFFFFFFFL
            if (w0 == 0xD503233FL && w1 == 0xD10343FFL) {
                if (detect >= 0) detectDup = true else detect = off.toInt()
            } else if (w0 == 0xD503245FL && w1 == 0xAA0003E8L) {
                if (cred >= 0) credDup = true else cred = off.toInt()
            }
            off += 4
        }
        if (detect < 0) throw IOException("vr.ko detect() signature not found")
        if (cred < 0) throw IOException("vr.ko cred-check signature not found")
        if (detectDup || credDup) throw IOException("vr.ko signatures are ambiguous")
        return detect to cred
    }

    /** Emits each decompressed legacy-LZ4 block; returning false stops decoding. */
    internal fun lz4Legacy(blob: ByteArray, sink: (ByteArray, Int) -> Boolean) {
        var pos = 4
        while (pos + 4 <= blob.size) {
            val size = Bin.u32(blob, pos).toLong() and 0xFFFFFFFFL
            pos += 4
            if (size <= 0 || pos.toLong() + size > blob.size) break
            if (!lz4Block(blob, pos, size.toInt(), sink)) return
            pos += size.toInt()
        }
    }

    private fun lz4Block(
        block: ByteArray,
        from: Int,
        count: Int,
        sink: (ByteArray, Int) -> Boolean,
    ): Boolean {
        var dst = ByteArray(minOf(maxOf(64, count * 3), 8 shl 20))
        var len = 0
        fun ensure(extra: Int) {
            if (len + extra > dst.size) {
                dst = dst.copyOf(maxOf(dst.size * 2, len + extra))
            }
        }
        var i = from
        val end = from + count
        while (i < end) {
            val token = block[i].toInt() and 0xFF
            i++
            var literal = token ushr 4
            if (literal == 15) {
                while (true) {
                    val s = block[i].toInt() and 0xFF
                    i++
                    literal += s
                    if (s != 255) break
                }
            }
            if (literal > 0) {
                if (i + literal > end) throw IOException("truncated lz4 literal")
                ensure(literal)
                System.arraycopy(block, i, dst, len, literal)
                len += literal
                i += literal
            }
            if (i >= end) break
            val distance = (block[i].toInt() and 0xFF) or ((block[i + 1].toInt() and 0xFF) shl 8)
            i += 2
            var match = (token and 0xF) + 4
            if ((token and 0xF) == 15) {
                while (true) {
                    val s = block[i].toInt() and 0xFF
                    i++
                    match += s
                    if (s != 255) break
                }
            }
            val start = len - distance
            if (start < 0) throw IOException("lz4 match before output start")
            ensure(match)
            for (k in 0 until match) {
                dst[len] = dst[start + k]
                len++
            }
        }
        return sink(dst, len)
    }

    private fun hasMagic(data: ByteArray, at: Int, magic: String): Boolean {
        if (at < 0 || at + magic.length > data.size) return false
        for (i in magic.indices) {
            if ((data[at + i].toInt() and 0xFF) != (magic[i].code and 0xFF)) return false
        }
        return true
    }

}
