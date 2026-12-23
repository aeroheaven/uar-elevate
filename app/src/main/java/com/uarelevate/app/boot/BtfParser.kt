package com.uarelevate.app.boot

/**
 * Minimal BTF reader: locates the `.BTF` blob inside the kernel image and
 * extracts the struct layouts the exploit depends on.
 */
internal class BtfParser(private val data: ByteArray) {

    data class StructInfo(
        val name: String,
        val size: Int,
        val members: Map<String, Int>,
    )

    fun findStructs(required: Set<String>): Map<String, StructInfo>? {
        var offset = 0
        while (offset + 24 < data.size) {
            if (data[offset] == 0x9f.toByte() && data[offset + 1] == 0xeb.toByte()) {
                parseCandidate(offset, required)?.let { return it }
            }
            offset += 4
        }
        return null
    }

    private fun parseCandidate(header: Int, required: Set<String>): Map<String, StructInfo>? {
        if (data[header + 2].toInt() != 1) return null
        val headerLength = Bin.u32(data, header + 4)
        val typeOffset = Bin.u32(data, header + 8)
        val typeLength = Bin.u32(data, header + 12)
        val stringOffset = Bin.u32(data, header + 16)
        val stringLength = Bin.u32(data, header + 20)
        if (headerLength != 24 || typeLength == 0) return null
        if (typeLength > 0x1000000 || stringLength > 0x1000000) return null
        // The kernel emits the type and string sections back to back.
        if (typeOffset != 0 || stringOffset != typeLength) return null
        val typesStart = header.toLong() + headerLength + typeOffset
        val stringsStart = header.toLong() + headerLength + stringOffset
        if (typesStart + typeLength > data.size || stringsStart + stringLength > data.size) return null
        if (stringLength == 0 || data[stringsStart.toInt()] != 0.toByte()) return null

        val stringsBase = stringsStart.toInt()
        val stringsSize = stringLength

        fun readString(nameOffset: Int): String {
            if (nameOffset < 0 || nameOffset >= stringsSize) return ""
            val start = stringsBase + nameOffset
            val end = ByteSearch.indexOfByte(data, 0, start, minOf(start + 256, stringsBase + stringsSize))
            if (end < 0) return ""
            return String(data, start, end - start, Charsets.ISO_8859_1)
        }

        val result = HashMap<String, StructInfo>()
        var cursor = typesStart.toInt()
        val end = typesStart.toInt() + typeLength
        while (cursor + 12 <= end) {
            val nameOffset = Bin.u32(data, cursor)
            val info = Bin.u32(data, cursor + 4)
            val size = Bin.u32(data, cursor + 8)
            cursor += 12
            val kind = (info ushr 24) and 0x1f
            val vlen = info and 0xffff
            val kindFlag = (info ushr 31) and 1
            when (kind) {
                0, 2, 7, 8, 9, 10, 11, 12, 16, 18 -> Unit
                1, 14 -> cursor += 4
                3 -> cursor += 12
                4, 5 -> {
                    if (vlen > 0x10000) return null
                    val members = LinkedHashMap<String, Int>(vlen)
                    repeat(vlen) {
                        if (cursor + 12 > end) return null
                        val memberName = readString(Bin.u32(data, cursor))
                        val memberOffset = Bin.u32(data, cursor + 8)
                        val bitOffset = if (kindFlag == 1) memberOffset and 0xFFFFFF else memberOffset
                        if (memberName.isNotEmpty()) members[memberName] = bitOffset / 8
                        cursor += 12
                    }
                    if (kind == 4) {
                        val name = readString(nameOffset)
                        if (name in required) result[name] = StructInfo(name, size, members)
                    }
                }
                6 -> cursor += vlen * 8
                13 -> cursor += vlen * 8
                15 -> cursor += vlen * 12
                // BTF_KIND_DECL_TAG carries a single s32 component index.
                17 -> cursor += 4
                19 -> cursor += vlen * 12
                else -> return null
            }
            if (cursor > end) return null
        }
        return result.takeIf { it.keys.containsAll(required) }
    }
}
