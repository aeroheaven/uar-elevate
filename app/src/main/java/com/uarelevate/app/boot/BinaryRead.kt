package com.uarelevate.app.boot

internal object Bin {
    fun u16(data: ByteArray, offset: Int): Int =
        (data[offset].toInt() and 0xFF) or ((data[offset + 1].toInt() and 0xFF) shl 8)

    fun u32(data: ByteArray, offset: Int): Int =
        (data[offset].toInt() and 0xFF) or
            ((data[offset + 1].toInt() and 0xFF) shl 8) or
            ((data[offset + 2].toInt() and 0xFF) shl 16) or
            ((data[offset + 3].toInt() and 0xFF) shl 24)

    fun u64(data: ByteArray, offset: Int): Long =
        (data[offset].toLong() and 0xFF) or
            ((data[offset + 1].toLong() and 0xFF) shl 8) or
            ((data[offset + 2].toLong() and 0xFF) shl 16) or
            ((data[offset + 3].toLong() and 0xFF) shl 24) or
            ((data[offset + 4].toLong() and 0xFF) shl 32) or
            ((data[offset + 5].toLong() and 0xFF) shl 40) or
            ((data[offset + 6].toLong() and 0xFF) shl 48) or
            ((data[offset + 7].toLong() and 0xFF) shl 56)
}

internal object ByteSearch {
    fun indexOf(data: ByteArray, needle: ByteArray, from: Int, until: Int = data.size): Int {
        if (needle.isEmpty()) return from.coerceAtMost(until)
        val last = minOf(until, data.size) - needle.size
        var i = from
        while (i <= last) {
            if (data[i] == needle[0]) {
                var j = 1
                while (j < needle.size && data[i + j] == needle[j]) j++
                if (j == needle.size) return i
            }
            i++
        }
        return -1
    }

    fun indexOfByte(data: ByteArray, value: Byte, from: Int, until: Int): Int {
        val end = minOf(until, data.size)
        var i = from
        while (i < end) {
            if (data[i] == value) return i
            i++
        }
        return -1
    }
}
