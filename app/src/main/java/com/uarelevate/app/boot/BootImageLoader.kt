package com.uarelevate.app.boot

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.RandomAccessFile
import java.util.zip.GZIPInputStream

internal class BootImage(
    val kernel: ByteArray,
    val release: String?,
)

/**
 * Reads the arm64 `Image` out of an Android boot image (or a raw Image) and
 * locates its UTS_RELEASE. Only what the constant extractor needs is decoded.
 */
internal object BootImageLoader {
    private const val PAGE = 0x1000
    private const val ARM64_MAGIC_OFFSET = 0x38

    fun load(file: File, onLog: (String) -> Unit): BootImage {
        val header = readPrefix(file, PAGE)
        val kernel: ByteArray
        if (header.size >= 8 && String(header, 0, 8, Charsets.ISO_8859_1) == "ANDROID!") {
            if (header.size < 44) throw IOException("boot header is truncated")
            val kernelSize = Bin.u32(header, 8)
            val ramdiskSize = Bin.u32(header, 12)
            val headerSize = Bin.u32(header, 20)
            val headerVersion = Bin.u32(header, 40)
            if (kernelSize <= 0) throw IOException("boot image kernel_size is invalid")
            val v4 = headerSize > 0 && headerVersion >= 3
            val kernelOffset = if (v4) PAGE else 0x800
            onLog(
                "[boot] header v$headerVersion kernel=0x${Integer.toHexString(kernelSize)} " +
                    "ramdisk=0x${Integer.toHexString(ramdiskSize)}",
            )
            kernel = readRange(file, kernelOffset.toLong(), kernelSize)
        } else {
            val whole = file.readBytes()
            if (!hasArm64Magic(whole)) {
                throw IOException("not an Android boot image (missing ANDROID! magic)")
            }
            kernel = whole
        }
        val inflated = inflate(kernel, onLog)
        if (!hasArm64Magic(inflated)) {
            throw IOException("not an arm64 Image (ARM64 magic missing at 0x38)")
        }
        onLog("[boot] arm64 Image file=0x${Integer.toHexString(inflated.size)}")
        return BootImage(inflated, findRelease(inflated))
    }

    private fun inflate(kernel: ByteArray, onLog: (String) -> Unit): ByteArray {
        if (kernel.size >= 2 && kernel[0] == 0x1f.toByte() && kernel[1] == 0x8b.toByte()) {
            val out = ByteArrayOutputStream(kernel.size * 2)
            GZIPInputStream(ByteArrayInputStream(kernel)).use { stream ->
                val buffer = ByteArray(1 shl 16)
                while (true) {
                    val read = stream.read(buffer)
                    if (read <= 0) break
                    out.write(buffer, 0, read)
                }
            }
            val inflated = out.toByteArray()
            onLog("[boot] kernel was gzip, inflated to 0x${Integer.toHexString(inflated.size)}")
            return inflated
        }
        if (kernel.size >= 4) {
            if (kernel[0] == 0x28.toByte() && kernel[1] == 0xb5.toByte() &&
                kernel[2] == 0x2f.toByte() && kernel[3] == 0xfd.toByte()
            ) {
                throw IOException("kernel is zstd-compressed; unpack it with magiskboot first")
            }
            if (kernel[0] == 0x04.toByte() && kernel[1] == 0x22.toByte() &&
                kernel[2] == 0x4d.toByte() && kernel[3] == 0x18.toByte()
            ) {
                throw IOException("kernel uses the lz4 frame format; unpack it with magiskboot first")
            }
            if (kernel[0] == 0x02.toByte() && kernel[1] == 0x21.toByte() &&
                kernel[2] == 0x4c.toByte() && kernel[3] == 0x18.toByte()
            ) {
                val out = ByteArrayOutputStream(kernel.size * 2)
                VendorBootParser.lz4Legacy(kernel) { block, count ->
                    out.write(block, 0, count)
                    true
                }
                val inflated = out.toByteArray()
                onLog("[boot] kernel was lz4(legacy), inflated to 0x${Integer.toHexString(inflated.size)}")
                return inflated
            }
        }
        return kernel
    }

    private fun hasArm64Magic(data: ByteArray): Boolean =
        data.size >= ARM64_MAGIC_OFFSET + 4 &&
            data[ARM64_MAGIC_OFFSET] == 'A'.code.toByte() &&
            data[ARM64_MAGIC_OFFSET + 1] == 'R'.code.toByte() &&
            data[ARM64_MAGIC_OFFSET + 2] == 'M'.code.toByte() &&
            data[ARM64_MAGIC_OFFSET + 3] == 0x64.toByte()

    private fun findRelease(kernel: ByteArray): String? {
        val needle = "Linux version ".toByteArray(Charsets.ISO_8859_1)
        val version = Regex("""^\d+\.\d+""")
        // The image also contains printf templates such as
        // "Linux version %s (%s)"; skip those and take the first real UTS_RELEASE.
        var from = 0
        while (true) {
            val start = ByteSearch.indexOf(kernel, needle, from)
            if (start < 0) return null
            var end = start + needle.size
            while (end < kernel.size) {
                val b = kernel[end].toInt() and 0xFF
                if (b == 0 || b == ' '.code || b == '\n'.code || b == '\t'.code) break
                end++
            }
            val text = String(kernel, start + needle.size, end - start - needle.size, Charsets.ISO_8859_1)
            if (version.containsMatchIn(text)) return text
            from = start + 1
        }
    }

    private fun readPrefix(file: File, size: Int): ByteArray {
        val length = minOf(size.toLong(), file.length()).toInt()
        if (length <= 0) throw IOException("image is empty")
        val out = ByteArray(length)
        RandomAccessFile(file, "r").use { it.readFully(out) }
        return out
    }

    private fun readRange(file: File, offset: Long, size: Int): ByteArray {
        if (offset + size > file.length()) throw IOException("boot kernel range is outside the file")
        val out = ByteArray(size)
        RandomAccessFile(file, "r").use { raf ->
            raf.seek(offset)
            raf.readFully(out)
        }
        return out
    }
}
