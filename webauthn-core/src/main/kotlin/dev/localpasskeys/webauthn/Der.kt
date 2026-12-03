package dev.localpasskeys.webauthn

import java.io.ByteArrayOutputStream

/** Just enough DER to read SPKI and the Android KeyDescription extension, and to write SPKI. */
internal class Der private constructor(val tag: Int, val bytes: ByteArray, val start: Int, val length: Int) {
    val end get() = start + length
    val content: ByteArray get() = bytes.copyOfRange(start, end)

    fun children(): List<Der> {
        val out = ArrayList<Der>()
        var p = start
        while (p < end) {
            val d = at(bytes, p)
            out += d
            p = d.end
        }
        if (p != end) throw WebAuthnException("DER child overruns its parent")
        return out
    }

    fun intValue(): Long {
        if (length == 0 || length > 8) throw WebAuthnException("DER integer of unsupported length")
        var v = if (bytes[start] < 0) -1L else 0L
        for (i in start until end) v = (v shl 8) or (bytes[i].toLong() and 0xff)
        return v
    }

    companion object {
        const val INTEGER = 0x02
        const val BIT_STRING = 0x03
        const val OCTET_STRING = 0x04
        const val NULL = 0x05
        const val OID = 0x06
        const val ENUMERATED = 0x0a
        const val SEQUENCE = 0x30
        const val SET = 0x31

        fun parse(b: ByteArray): Der {
            val d = at(b, 0)
            if (d.end != b.size) throw WebAuthnException("trailing bytes after DER")
            return d
        }

        fun at(b: ByteArray, off: Int): Der {
            if (off + 2 > b.size) throw WebAuthnException("truncated DER")
            var p = off
            var tag = b[p++].toInt() and 0xff
            if (tag and 0x1f == 0x1f) {
                // high-tag-number form (the KeyDescription uses context tags up to 7xx)
                var t = 0
                do {
                    val x = b[p++].toInt() and 0xff
                    t = (t shl 7) or (x and 0x7f)
                } while (x and 0x80 != 0)
                tag = (tag shl 24) or t
            }
            var len = b[p++].toInt() and 0xff
            if (len and 0x80 != 0) {
                val n = len and 0x7f
                if (n == 0 || n > 4) throw WebAuthnException("unsupported DER length")
                len = 0
                repeat(n) { len = (len shl 8) or (b[p++].toInt() and 0xff) }
            }
            if (len < 0 || p + len > b.size) throw WebAuthnException("truncated DER")
            return Der(tag, b, p, len)
        }

        fun encode(tag: Int, content: ByteArray): ByteArray {
            val out = ByteArrayOutputStream()
            out.write(tag)
            val n = content.size
            when {
                n < 0x80 -> out.write(n)
                n < 0x100 -> { out.write(0x81); out.write(n) }
                n < 0x10000 -> { out.write(0x82); out.write(n shr 8); out.write(n and 0xff) }
                else -> { out.write(0x83); out.write(n shr 16); out.write((n shr 8) and 0xff); out.write(n and 0xff) }
            }
            out.write(content)
            return out.toByteArray()
        }

        fun oid(dotted: String): ByteArray {
            val parts = dotted.split('.').map { it.toLong() }
            val out = ByteArrayOutputStream()
            out.write((parts[0] * 40 + parts[1]).toInt())
            for (v in parts.drop(2)) {
                val stack = ArrayList<Int>()
                var x = v
                stack += (x and 0x7f).toInt()
                x = x shr 7
                while (x > 0) { stack += ((x and 0x7f) or 0x80).toInt(); x = x shr 7 }
                stack.reversed().forEach(out::write)
            }
            return encode(OID, out.toByteArray())
        }
    }
}
