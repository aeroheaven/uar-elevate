package com.uarelevate.app.boot

import java.io.IOException

/**
 * Legacy-LZ4 decoder for the kernel blob inside a boot image, taken from
 * `VendorBootParser.lz4Legacy` of aeroheaven/cve-2026-99491-kernel-elevate
 * (GPL-3.0). Only the frame walker is carried over: the vendor-ramdisk and
 * vendor-module parsing of the original is not used by this tool, which works
 * from the boot image the user picks by hand.
 *
 * Legacy frames (`02 21 4c 18`) are a plain sequence of
 * `u32 length + block` pairs; the modern frame format is rejected by
 * BootImageLoader before we get here.
 */
internal object VendorBootParser {

    /** Emits each decompressed legacy-LZ4 block; returning false stops decoding. */
    fun lz4Legacy(blob: ByteArray, sink: (ByteArray, Int) -> Boolean) {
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
}
