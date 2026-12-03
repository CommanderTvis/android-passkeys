package dev.localpasskeys.webauthn

import java.io.ByteArrayOutputStream

/** The CBOR subset WebAuthn uses: integers, byte and text strings, arrays, maps, booleans and null. */
sealed interface Cbor {
    data class Int(val value: Long) : Cbor
    class Bytes(val value: ByteArray) : Cbor {
        override fun equals(other: Any?) = other is Bytes && other.value.contentEquals(value)
        override fun hashCode() = value.contentHashCode()
        override fun toString() = "Bytes(" + value.size + ")"
    }
    data class Text(val value: String) : Cbor
    data class Array(val items: List<Cbor>) : Cbor
    data class Map(val entries: LinkedHashMap<Cbor, Cbor>) : Cbor {
        operator fun get(key: Long): Cbor? = entries[Int(key)]
        operator fun get(key: String): Cbor? = entries[Text(key)]
    }
    data class Bool(val value: Boolean) : Cbor
    data object Null : Cbor

    companion object {
        fun map(vararg pairs: Pair<Any, Cbor>): Map {
            val m = LinkedHashMap<Cbor, Cbor>()
            for ((k, v) in pairs) {
                val key = when (k) {
                    is kotlin.Int -> Int(k.toLong())
                    is Long -> Int(k)
                    is String -> Text(k)
                    else -> throw IllegalArgumentException("unsupported map key " + k)
                }
                m[key] = v
            }
            return Map(m)
        }

        fun encode(value: Cbor): ByteArray = ByteArrayOutputStream().also { write(it, value) }.toByteArray()

        /** Decodes one item and returns it with the number of bytes it occupied. */
        fun decodePrefix(bytes: ByteArray, offset: kotlin.Int = 0): Pair<Cbor, kotlin.Int> {
            val r = Reader(bytes, offset)
            val v = r.read(0)
            return v to (r.pos - offset)
        }

        fun decode(bytes: ByteArray): Cbor {
            val (v, n) = decodePrefix(bytes)
            if (n != bytes.size) throw WebAuthnException("trailing bytes after CBOR item")
            return v
        }

        /** CTAP2 canonical order: shorter encoded keys first, then bytewise. */
        private fun canonicalKeyOrder(a: ByteArray, b: ByteArray): kotlin.Int {
            if (a.size != b.size) return a.size - b.size
            for (i in a.indices) {
                val d = (a[i].toInt() and 0xff) - (b[i].toInt() and 0xff)
                if (d != 0) return d
            }
            return 0
        }

        private fun head(out: ByteArrayOutputStream, major: kotlin.Int, n: Long) {
            val m = major shl 5
            when {
                n < 24 -> out.write(m or n.toInt())
                n < 0x100 -> { out.write(m or 24); out.write(n.toInt()) }
                n < 0x10000 -> { out.write(m or 25); out.write((n shr 8).toInt() and 0xff); out.write(n.toInt() and 0xff) }
                n < 0x100000000L -> { out.write(m or 26); for (s in 24 downTo 0 step 8) out.write((n shr s).toInt() and 0xff) }
                else -> { out.write(m or 27); for (s in 56 downTo 0 step 8) out.write((n shr s).toInt() and 0xff) }
            }
        }

        private fun write(out: ByteArrayOutputStream, v: Cbor) {
            when (v) {
                is Int -> if (v.value >= 0) head(out, 0, v.value) else head(out, 1, -1 - v.value)
                is Bytes -> { head(out, 2, v.value.size.toLong()); out.write(v.value) }
                is Text -> { val b = v.value.toByteArray(Charsets.UTF_8); head(out, 3, b.size.toLong()); out.write(b) }
                is Array -> { head(out, 4, v.items.size.toLong()); v.items.forEach { write(out, it) } }
                is Map -> {
                    head(out, 5, v.entries.size.toLong())
                    v.entries.entries
                        .map { encode(it.key) to it.value }
                        .sortedWith { a, b -> canonicalKeyOrder(a.first, b.first) }
                        .forEach { (k, value) -> out.write(k); write(out, value) }
                }
                is Bool -> out.write(if (v.value) 0xf5 else 0xf4)
                Null -> out.write(0xf6)
            }
        }
    }

    private class Reader(val b: ByteArray, var pos: kotlin.Int) {
        fun u8(): kotlin.Int {
            if (pos >= b.size) throw WebAuthnException("truncated CBOR")
            return b[pos++].toInt() and 0xff
        }

        fun arg(info: kotlin.Int): Long = when {
            info < 24 -> info.toLong()
            info == 24 -> u8().toLong()
            info == 25 -> ((u8() shl 8) or u8()).toLong()
            info == 26 -> { var n = 0L; repeat(4) { n = (n shl 8) or u8().toLong() }; n }
            info == 27 -> {
                var n = 0L
                repeat(8) { n = (n shl 8) or u8().toLong() }
                if (n < 0) throw WebAuthnException("CBOR integer out of range")
                n
            }
            else -> throw WebAuthnException("indefinite-length CBOR is not accepted")
        }

        fun take(n: Long): ByteArray {
            if (n > b.size - pos) throw WebAuthnException("truncated CBOR")
            val out = b.copyOfRange(pos, pos + n.toInt())
            pos += n.toInt()
            return out
        }

        fun read(depth: kotlin.Int): Cbor {
            if (depth > 16) throw WebAuthnException("CBOR nested too deeply")
            val ib = u8()
            val major = ib shr 5
            val info = ib and 0x1f
            return when (major) {
                0 -> Int(arg(info))
                1 -> Int(-1 - arg(info))
                2 -> Bytes(take(arg(info)))
                3 -> Text(String(take(arg(info)), Charsets.UTF_8))
                4 -> { val n = arg(info); Array(List(n.toInt()) { read(depth + 1) }) }
                5 -> {
                    val n = arg(info)
                    val m = LinkedHashMap<Cbor, Cbor>()
                    repeat(n.toInt()) {
                        val k = read(depth + 1)
                        if (m.containsKey(k)) throw WebAuthnException("duplicate CBOR map key")
                        m[k] = read(depth + 1)
                    }
                    Map(m)
                }
                7 -> when (info) {
                    20 -> Bool(false)
                    21 -> Bool(true)
                    22 -> Null
                    else -> throw WebAuthnException("unsupported CBOR simple value " + info)
                }
                else -> throw WebAuthnException("unsupported CBOR major type " + major)
            }
        }
    }
}

internal fun Cbor?.asBytes(what: String): ByteArray = (this as? Cbor.Bytes)?.value ?: throw WebAuthnException(what + " is not a byte string")
internal fun Cbor?.asLong(what: String): Long = (this as? Cbor.Int)?.value ?: throw WebAuthnException(what + " is not an integer")
internal fun Cbor?.asText(what: String): String = (this as? Cbor.Text)?.value ?: throw WebAuthnException(what + " is not a text string")
internal fun Cbor?.asMap(what: String): Cbor.Map = this as? Cbor.Map ?: throw WebAuthnException(what + " is not a map")
