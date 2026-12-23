package com.uarelevate.app.boot

import java.io.IOException

/**
 * Decodes the in-kernel kallsyms tables of a 5.15 arm64 Image.
 *
 * Layout (BASE_RELATIVE):
 * `kallsyms_offsets[] -> padding -> relative_base (u64) -> num_syms (u32) -> names[]`.
 * The offsets array may be 8-byte padded before `relative_base`, so the candidate
 * starts `p - 4n` and `p - 4n - pad` are both scored and the sorted one wins.
 */
internal class KallsymsParser(
    private val data: ByteArray,
    private val onLog: (String) -> Unit,
) {
    val syms = HashMap<String, Long>(1 shl 18)
    /** 仅大写类型（T/D/B/R）的全局符号，供 profile 的 syms 表使用。 */
    val globals = HashMap<String, Long>(1 shl 17)

    var relativeBase: Long = 0L
        private set

    fun parse() {
        val (tokenTable, tokenIndex) = findTokenTable()
            ?: throw IOException("kallsyms token table not found (not a BASE_RELATIVE arm64 Image?)")
        val tokens = Array(256) { i ->
            val start = tokenTable + Bin.u16(data, tokenIndex + 2 * i)
            val end = ByteSearch.indexOfByte(data, 0, start, minOf(start + 40, data.size))
            if (end < 0) throw IOException("kallsyms token table is truncated")
            String(data, start, end - start, Charsets.ISO_8859_1)
        }
        if (parseLegacy(tokens, tokenTable)) return
        throw IOException("kallsyms names not decoded")
    }

    /** 5.x: offsets[] -> padding -> relative_base(u64) -> num_syms(u32) -> names[]. */
    private fun parseLegacy(tokens: Array<String>, tokenTable: Int): Boolean {
        for ((namesEnd, markerCount) in markers(tokenTable)) {
            var p = namesEnd - 8
            val low = maxOf(0, namesEnd - 0x800000)
            while (p > low) {
                if (p >= 0 && p + 12 <= data.size) {
                    val relative = Bin.u64(data, p)
                    val num = Bin.u32(data, p + 8).toLong() and 0xFFFFFFFFL
                    val plausible =
                        (relative ushr 40) == 0xFFFFFFL &&
                            num in 1..0x400000L &&
                            num > (markerCount - 1).toLong() * 256 &&
                            num <= markerCount.toLong() * 256
                    if (plausible) {
                        for (namesStart in intArrayOf(p + 16, p + 12)) {
                            val decoded = decodeNames(namesStart, num.toInt(), tokens) ?: continue
                            val names = decoded.first
                            val namesEndActual = decoded.second
                            if (namesEndActual < namesEnd - 8 || namesEndActual > namesEnd) continue

                            val chosen = chooseOffsetsStart(p, num.toInt()) ?: continue
                            val offsetsStart = chosen.first
                            for (i in 0 until num.toInt()) {
                                val name = names[i]
                                if (name.length <= 1) continue
                                val offset = Bin.u32(data, offsetsStart + 4 * i).toLong() and 0xFFFFFFFFL
                                val symbol = name.substring(1)
                                val address = relative + offset
                                syms[symbol] = address
                                if (name[0].isUpperCase()) globals[symbol] = address
                            }
                            relativeBase = relative
                            onLog(
                                "[ksym] $num symbols, relative_base=0x${java.lang.Long.toHexString(relative)}, " +
                                    "sorted=${"%.1f".format(chosen.second * 100)}%",
                            )
                            return true
                        }
                    }
                }
                p -= 8
            }
        }
        return false
    }

    /** Returns the best offsets-array start and the fraction of ascending entries. */
    private fun chooseOffsetsStart(relativeBaseOffset: Int, count: Int): Pair<Int, Double>? {
        val base = 4L * count
        val candidates = linkedSetOf(
            relativeBaseOffset - base,
            relativeBaseOffset - base - (base % 8L),
            relativeBaseOffset - base - 4L,
        )
        var best: Pair<Int, Double>? = null
        for (candidate in candidates) {
            if (candidate < 0 || candidate + base > data.size) continue
            val start = candidate.toInt()
            var ascending = 0
            var previous = -1L
            for (i in 0 until count) {
                val value = Bin.u32(data, start + 4 * i).toLong() and 0xFFFFFFFFL
                if (value >= previous) ascending++
                previous = value
            }
            val ratio = ascending.toDouble() / count
            if (best == null || ratio > best.second) best = start to ratio
        }
        return best?.takeIf { it.second >= 0.97 }
    }

    private fun findTokenTable(): Pair<Int, Int>? {
        val zeroPair = byteArrayOf(0, 0)
        var pos = 0
        while (true) {
            pos = ByteSearch.indexOf(data, zeroPair, pos)
            if (pos < 0) return null
            val stop = minOf(pos + 16, data.size - 520)
            var p = pos
            while (p < stop) {
                if (Bin.u16(data, p + 2) != 0) {
                    val last = Bin.u16(data, p + 510)
                    if (last in 0x100..0x4000) {
                        var previous = 0
                        var monotonic = true
                        for (i in 1 until 256) {
                            val value = Bin.u16(data, p + 2 * i)
                            if (value <= previous || value - previous > 40) {
                                monotonic = false
                                break
                            }
                            previous = value
                        }
                        if (monotonic) {
                            for (pad in 0..12) {
                                val table = p - pad - last
                                if (table < 0) continue
                                var cursor = table
                                var cumulativeOk = true
                                for (i in 0 until 256) {
                                    val end = ByteSearch.indexOfByte(
                                        data, 0, cursor, minOf(cursor + 40, data.size),
                                    )
                                    if (end < 0 || cursor - table != Bin.u16(data, p + 2 * i)) {
                                        cumulativeOk = false
                                        break
                                    }
                                    cursor = end + 1
                                }
                                if (cumulativeOk && cursor >= p - 16 && cursor <= p) return table to p
                            }
                        }
                    }
                }
                p += 2
            }
            pos += 1
        }
    }

    private fun markers(tokenTable: Int): List<Pair<Int, Int>> {
        val out = ArrayList<Pair<Int, Int>>()
        val stop = maxOf(tokenTable - 17, -1)
        var e = tokenTable
        while (e > stop) {
            var count = 0
            var last = 0L
            var p = e - 4
            while (p >= 0) {
                val value = Bin.u32(data, p).toLong() and 0xFFFFFFFFL
                if (count > 0 && value >= last) break
                last = value
                count++
                if (count > 0x4000) break
                p -= 4
            }
            if (count > 1 && last == 0L) out += (e - 4 * count) to count
            e -= 4
        }
        return out
    }

    private fun decodeNames(start: Int, count: Int, tokens: Array<String>): Pair<List<String>, Int>? {
        var cursor = start
        val names = ArrayList<String>(count)
        repeat(count) {
            if (cursor >= data.size) return null
            var length = data[cursor].toInt() and 0xFF
            cursor++
            // Linux 6.1+ "big" symbols: MSB set means one extra length byte.
            if (length and 0x80 != 0) {
                if (cursor >= data.size) return null
                length = (length and 0x7F) or ((data[cursor].toInt() and 0xFF) shl 7)
                cursor++
            }
            if (length == 0 || cursor + length > data.size) return null
            val builder = StringBuilder(length)
            for (i in 0 until length) {
                builder.append(tokens[data[cursor + i].toInt() and 0xFF])
            }
            names += builder.toString()
            cursor += length
        }
        return names to cursor
    }
}
