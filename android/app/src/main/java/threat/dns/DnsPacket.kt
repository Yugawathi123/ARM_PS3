package threat.dns

import java.net.InetAddress
import java.nio.ByteBuffer

/**
 * The few packet operations the DNS-only VPN needs, nothing more: read an IPv4/IPv6 + UDP packet sent to the virtual DNS
 * address, read the DNS question (and the answer's addresses, for the hijack check), and wrap a DNS reply back into an
 * IP + UDP packet. Payloads other than DNS headers and names are never inspected (only DNS goes into the tunnel anyway).
 */
object DnsPacket {
    class Udp(val v6: Boolean, val src: ByteArray, val dst: ByteArray, val srcPort: Int, val dstPort: Int, val payload: ByteArray)

    class Query(val id: Int, val qname: String, val qtype: Int, val questionEnd: Int)

    class Answer(val rcode: Int, val addresses: List<String>)

    private fun u8(b: ByteArray, i: Int) = b[i].toInt() and 0xff
    private fun u16(b: ByteArray, i: Int) = (u8(b, i) shl 8) or u8(b, i + 1)

    /** IPv4 or IPv6 UDP packet -> its parts; null for anything else (TCP, fragments, IPv6 extension headers). */
    fun parseUdp(p: ByteArray, len: Int = p.size): Udp? {
        if (len < 1) return null
        return when (u8(p, 0) shr 4) {
            4 -> {
                if (len < 20) return null
                val ihl = (u8(p, 0) and 0x0f) * 4
                val total = u16(p, 2)
                if (u8(p, 9) != 17 || ihl < 20 || total > len || total < ihl + 8) return null
                if ((u16(p, 6) and 0x3fff) != 0) return null                 // fragment
                val ulen = u16(p, ihl + 4)
                if (ulen < 8 || ihl + ulen > total) return null
                Udp(false, p.copyOfRange(12, 16), p.copyOfRange(16, 20), u16(p, ihl), u16(p, ihl + 2),
                    p.copyOfRange(ihl + 8, ihl + ulen))
            }
            6 -> {
                if (len < 48 || u8(p, 6) != 17) return null
                val plen = u16(p, 4)
                if (40 + plen > len) return null
                val ulen = u16(p, 44)
                if (ulen < 8 || ulen > plen) return null
                Udp(true, p.copyOfRange(8, 24), p.copyOfRange(24, 40), u16(p, 40), u16(p, 42), p.copyOfRange(48, 40 + ulen))
            }
            else -> null
        }
    }

    /** Reads a (possibly compressed) DNS name starting at [start]; returns (name, offset after the name in place). */
    fun readName(m: ByteArray, start: Int): Pair<String, Int>? {
        val sb = StringBuilder()
        var i = start
        var end = -1
        var jumps = 0
        while (true) {
            if (i >= m.size) return null
            val l = u8(m, i)
            when {
                l == 0 -> { if (end < 0) end = i + 1; break }
                l and 0xc0 == 0xc0 -> {
                    if (i + 1 >= m.size || ++jumps > 16) return null
                    if (end < 0) end = i + 2
                    i = ((l and 0x3f) shl 8) or u8(m, i + 1)
                }
                l and 0xc0 != 0 -> return null
                else -> {
                    if (i + 1 + l > m.size || sb.length + l > 253) return null
                    if (sb.isNotEmpty()) sb.append('.')
                    for (k in i + 1..i + l) {
                        val c = u8(m, k)
                        // names are ASCII on the wire (IDN is punycode); anything else is kept escaped, not decoded
                        if (c in 0x21..0x7e && c != '.'.code && c != '\\'.code) sb.append(c.toChar()) else sb.append("\\%03d".format(c))
                    }
                    i += 1 + l
                }
            }
        }
        return sb.toString().lowercase() to end
    }

    /** A standard query with one question; null otherwise (responses, multiple questions, garbage). */
    fun parseQuery(m: ByteArray): Query? {
        if (m.size < 12) return null
        val flags = u16(m, 2)
        if (flags and 0x8000 != 0 || (flags shr 11) and 0xf != 0) return null     // a response, or not QUERY
        if (u16(m, 4) != 1) return null
        val (name, off) = readName(m, 12) ?: return null
        if (off + 4 > m.size) return null
        return Query(u16(m, 0), name, u16(m, off), off + 4)
    }

    /** rcode and A / AAAA addresses of a response (for the hijack check); null if it is not a response. */
    fun parseAnswer(m: ByteArray): Answer? {
        if (m.size < 12 || u16(m, 2) and 0x8000 == 0) return null
        val rcode = u16(m, 2) and 0xf
        var i = 12
        repeat(u16(m, 4)) { i = (readName(m, i) ?: return Answer(rcode, emptyList())).second + 4 }
        val out = ArrayList<String>()
        repeat(u16(m, 6)) {
            val (_, off) = readName(m, i) ?: return Answer(rcode, out)
            if (off + 10 > m.size) return Answer(rcode, out)
            val type = u16(m, off); val rdlen = u16(m, off + 8)
            val rd = off + 10
            if (rd + rdlen > m.size) return Answer(rcode, out)
            if ((type == 1 && rdlen == 4) || (type == 28 && rdlen == 16))
                out.add(InetAddress.getByAddress(m.copyOfRange(rd, rd + rdlen)).hostAddress!!.substringBefore('%'))
            i = rd + rdlen
        }
        return Answer(rcode, out)
    }

    val QTYPES = mapOf(1 to "A", 2 to "NS", 5 to "CNAME", 6 to "SOA", 12 to "PTR", 15 to "MX", 16 to "TXT", 28 to "AAAA",
        33 to "SRV", 64 to "SVCB", 65 to "HTTPS")
    val RCODES = mapOf(0 to "NOERROR", 1 to "FORMERR", 2 to "SERVFAIL", 3 to "NXDOMAIN", 4 to "NOTIMP", 5 to "REFUSED")

    /** A reply to [query] with [rcode] and no answers (NXDOMAIN for a blocked name, SERVFAIL when no resolver answers). */
    fun reply(query: ByteArray, q: Query, rcode: Int): ByteArray {
        val r = query.copyOfRange(0, q.questionEnd)
        val rd = u8(query, 2) and 0x01
        r[2] = (0x80 or rd).toByte()                 // QR=1, opcode 0, RD copied
        r[3] = (0x80 or rcode).toByte()              // RA=1
        for (k in 6 until 12) r[k] = 0               // no answer, authority or additional records
        return r
    }

    /** Wraps [payload] in UDP + IP, from the query's destination back to its source. */
    fun wrapReply(q: Udp, payload: ByteArray): ByteArray {
        val ulen = 8 + payload.size
        return if (!q.v6) {
            val p = ByteBuffer.allocate(20 + ulen)
            p.put(0x45.toByte()).put(0).putShort((20 + ulen).toShort()).putShort(0).putShort(0x4000.toShort())
                .put(64).put(17).putShort(0).put(q.dst).put(q.src)
            val a = p.array()
            val c = checksum(a, 0, 20, 0)
            a[10] = (c shr 8).toByte(); a[11] = c.toByte()
            udp(p, q, payload, ulen)
            val pseudo = sum(q.dst) + sum(q.src) + 17 + ulen
            val uc = checksum(a, 20, ulen, pseudo).let { if (it == 0) 0xffff else it }
            a[26] = (uc shr 8).toByte(); a[27] = uc.toByte()
            a
        } else {
            val p = ByteBuffer.allocate(40 + ulen)
            p.putInt(0x60000000).putShort(ulen.toShort()).put(17).put(64).put(q.dst).put(q.src)
            udp(p, q, payload, ulen)
            val a = p.array()
            val pseudo = sum(q.dst) + sum(q.src) + ulen + 17
            val uc = checksum(a, 40, ulen, pseudo).let { if (it == 0) 0xffff else it }
            a[46] = (uc shr 8).toByte(); a[47] = uc.toByte()
            a
        }
    }

    private fun udp(p: ByteBuffer, q: Udp, payload: ByteArray, ulen: Int) {
        p.putShort(q.dstPort.toShort()).putShort(q.srcPort.toShort()).putShort(ulen.toShort()).putShort(0).put(payload)
    }

    private fun sum(b: ByteArray): Int { var s = 0; var i = 0; while (i < b.size) { s += u16(b, i); i += 2 }; return s }

    /** RFC 1071 one's-complement checksum of a[off, off+len) plus [initial]. */
    fun checksum(a: ByteArray, off: Int, len: Int, initial: Int): Int {
        var s = initial.toLong()
        var i = off
        while (i + 1 < off + len) { s += u16(a, i); i += 2 }
        if (i < off + len) s += u8(a, i) shl 8
        while (s shr 16 != 0L) s = (s and 0xffff) + (s shr 16)
        return (s.inv() and 0xffff).toInt()
    }
}
