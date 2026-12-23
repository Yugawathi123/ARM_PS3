package threat.net

import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * core/network/packets.py: pcap / pcapng reader and packet parser. Header fields only (no payload is kept), plus the
 * DNS question name and cleartext-login markers. Same decisions as Python on every test capture (EngineNetParityTest).
 */
class Pkt(
    val ts: Double,
    val wireLen: Int,
) {
    var l3: String? = null
    var src = ""
    var dst = ""
    var proto = 0
    var sport = 0
    var dport = 0
    var flags = 0
    var win = 0
    var hdrLen = 0
    var payload = 0
    var ttl = 0
    var icmpType = -1
    var arpOp = 0
    var srcMac = ""
    var dstMac = ""
    var dns: Dns? = null
    var cleartext = ""

    class Dns(val qname: String, val isResponse: Boolean, val rcode: Int, val qtype: Int)
}

class PcapException(msg: String) : Exception(msg)

object NetPackets {
    const val FIN = 0x01; const val SYN = 0x02; const val RST = 0x04; const val PSH = 0x08
    const val ACK = 0x10; const val URG = 0x20
    const val LT_NULL = 0; const val LT_ETHERNET = 1; const val LT_RAW = 101; const val LT_SLL = 113; const val LT_SLL2 = 276
    const val LT_IPV4 = 228; const val LT_IPV6 = 229; const val LT_RAW_OLD = 12
    private val DNS_PORTS = setOf(53, 5353)

    private fun u8(b: ByteArray, o: Int) = b[o].toInt() and 0xFF
    private fun u16(b: ByteArray, o: Int) = (u8(b, o) shl 8) or u8(b, o + 1)
    private fun u32(b: ByteArray, o: Int) = (u16(b, o).toLong() shl 16) or u16(b, o + 2).toLong()

    fun ip4(b: ByteArray, o: Int) = "${u8(b, o)}.${u8(b, o + 1)}.${u8(b, o + 2)}.${u8(b, o + 3)}"

    /** RFC 5952, same as Python's ipaddress (longest zero run of 2+ words compressed, first one on ties). */
    fun ip6(b: ByteArray, o: Int): String {
        val w = IntArray(8) { u16(b, o + 2 * it) }
        var bestS = -1; var bestN = 0; var curS = -1; var curN = 0
        for (i in 0 until 8) {
            if (w[i] == 0) {
                if (curS >= 0) curN++ else { curS = i; curN = 1 }
                if (curN > bestN) { bestS = curS; bestN = curN }
            } else { curS = -1; curN = 0 }
        }
        fun hex(r: IntRange) = r.joinToString(":") { Integer.toHexString(w[it]) }
        if (bestN < 2) return hex(0 until 8)
        return hex(0 until bestS) + "::" + hex(bestS + bestN until 8)
    }

    fun mac(b: ByteArray, o: Int) = (0 until 6).joinToString(":") { "%02x".format(u8(b, o + it)) }

    // ------------------------------------------------------------------ DNS
    private fun dnsName(buf: ByteArray, start: Int, end: Int): Pair<String?, Int> {
        val labels = ArrayList<String>()
        var off = start; var jumped = false; var after = start; var depth = 0
        while (off < end && depth < 20) {
            val n = u8(buf, off)
            if (n == 0) { off++; break }
            if (n and 0xC0 == 0xC0) {
                if (off + 1 >= end) return null to off
                val ptr = ((n and 0x3F) shl 8) or u8(buf, off + 1)
                if (!jumped) after = off + 2
                jumped = true; off = ptr; depth++
                continue
            }
            if (off + 1 + n > end) return null to off
            labels.add(String(buf, off + 1, n, Charsets.ISO_8859_1))
            off += 1 + n
        }
        return labels.joinToString(".").lowercase() to (if (jumped) after else off)
    }

    /** dns bytes are buf[start, end) (the message starts at `start`; compression pointers are relative to it). */
    fun parseDns(buf0: ByteArray, start: Int, end: Int): Pkt.Dns? {
        if (end - start < 12) return null
        val buf = buf0.copyOfRange(start, end)
        val flags = u16(buf, 2); val qd = u16(buf, 4)
        if (qd < 1) return null
        val (name, off) = dnsName(buf, 12, buf.size)
        if (name == null || off + 4 > buf.size) return null
        return Pkt.Dns(name, flags and 0x8000 != 0, flags and 0x000F, u16(buf, off))
    }

    private fun cleartext(dport: Int, data: ByteArray, s: Int, e: Int): String {
        if (e <= s) return ""
        if (dport == 23) return "telnet"
        if (dport == 21 && e - s >= 5 && String(data, s, 5, Charsets.ISO_8859_1).uppercase() == "USER ") return "ftp_user"
        if (dport in setOf(80, 8080, 8000)) {
            val head = String(data, s, minOf(2048, e - s), Charsets.ISO_8859_1).lowercase()
            if ("\r\nauthorization: basic " in head) return "http_basic"
        }
        return ""
    }

    // ------------------------------------------------------------------ parser
    fun parse(ts: Double, data: ByteArray, linktype: Int, wireLen: Int = data.size): Pkt {
        val p = Pkt(ts, wireLen)
        var off: Int
        var eth: Int
        when (linktype) {
            LT_ETHERNET -> {
                if (data.size < 14) return p
                p.dstMac = mac(data, 0); p.srcMac = mac(data, 6)
                eth = u16(data, 12); off = 14
                while ((eth == 0x8100 || eth == 0x88A8 || eth == 0x9100) && off + 4 <= data.size) { eth = u16(data, off + 2); off += 4 }
            }
            LT_SLL -> {
                if (data.size < 16) return p
                if (u16(data, 4) == 6) p.srcMac = mac(data, 6)
                eth = u16(data, 14); off = 16
            }
            LT_SLL2 -> {
                if (data.size < 20) return p
                eth = u16(data, 0); off = 20
                if (u8(data, 11) == 6) p.srcMac = mac(data, 12)
            }
            LT_NULL -> {
                if (data.size < 4) return p
                var fam = ByteBuffer.wrap(data, 0, 4).order(ByteOrder.LITTLE_ENDIAN).int.toLong() and 0xFFFFFFFFL
                if (fam > 0xFFFF) fam = u32(data, 0)
                eth = when (fam) { 2L -> 0x0800; 10L, 24L, 28L, 30L -> 0x86DD; else -> 0 }; off = 4
            }
            LT_RAW, LT_RAW_OLD, LT_IPV4, LT_IPV6 -> {
                if (data.isEmpty()) return p
                val v = u8(data, 0) shr 4
                eth = if (v == 4) 0x0800 else if (v == 6) 0x86DD else 0; off = 0
            }
            else -> return p
        }
        return when (eth) { 0x0806 -> arp(p, data, off); 0x0800 -> ipv4(p, data, off); 0x86DD -> ipv6(p, data, off); else -> p }
    }

    private fun arp(p: Pkt, d: ByteArray, off: Int): Pkt {
        if (off + 28 > d.size) return p
        if (u16(d, off + 2) != 0x0800 || u8(d, off + 4) != 6 || u8(d, off + 5) != 4) return p
        p.l3 = "arp"; p.arpOp = u16(d, off + 6)
        p.srcMac = mac(d, off + 8); p.src = ip4(d, off + 14)
        p.dstMac = mac(d, off + 18); p.dst = ip4(d, off + 24)
        return p
    }

    private fun ipv4(p: Pkt, d: ByteArray, off: Int): Pkt {
        if (off + 20 > d.size) return p
        val vihl = u8(d, off); val ihl = (vihl and 0x0F) * 4
        if (vihl shr 4 != 4 || ihl < 20) return p
        val total = u16(d, off + 2); val frag = u16(d, off + 6)
        p.l3 = "ip4"; p.ttl = u8(d, off + 8); p.proto = u8(d, off + 9)
        p.src = ip4(d, off + 12); p.dst = ip4(d, off + 16)
        if (frag and 0x1FFF != 0) return p
        val end = if (total >= ihl) minOf(d.size, off + total) else d.size
        val ipPayload = if (total >= ihl) total - ihl else d.size - off - ihl
        return l4(p, d, off + ihl, end, ipPayload)
    }

    private fun ipv6(p: Pkt, d: ByteArray, off: Int): Pkt {
        if (off + 40 > d.size) return p
        val plen = u16(d, off + 4)
        var nxt = u8(d, off + 6); p.ttl = u8(d, off + 7)
        p.l3 = "ip6"; p.src = ip6(d, off + 8); p.dst = ip6(d, off + 24)
        var cur = off + 40
        val end = minOf(d.size, off + 40 + plen)
        var remaining = plen
        for (i in 0 until 8) {
            if ((nxt == 0 || nxt == 43 || nxt == 60) && cur + 8 <= d.size) {
                val n = (u8(d, cur + 1) + 1) * 8
                nxt = u8(d, cur); cur += n; remaining -= n
            } else if (nxt == 44 && cur + 8 <= d.size) {
                val fragOff = u16(d, cur + 2) shr 3
                nxt = u8(d, cur); cur += 8; remaining -= 8
                if (fragOff != 0) { p.proto = nxt; return p }
            } else break
        }
        p.proto = nxt
        return l4(p, d, cur, end, remaining)
    }

    private fun l4(p: Pkt, d: ByteArray, off: Int, end: Int, ipPayload: Int): Pkt {
        if (p.proto == 6 && off + 20 <= d.size) {
            p.sport = u16(d, off); p.dport = u16(d, off + 2)
            p.hdrLen = (u8(d, off + 12) shr 4) * 4
            p.flags = u8(d, off + 13); p.win = u16(d, off + 14)
            p.payload = maxOf(0, ipPayload - p.hdrLen)
            val bs = off + p.hdrLen
            val be = maxOf(bs, end)
            if (p.payload > 0) {
                if ((p.sport in DNS_PORTS || p.dport in DNS_PORTS) && be - bs > 2) p.dns = parseDns(d, bs + 2, minOf(be, d.size))
                p.cleartext = cleartext(p.dport, d, minOf(bs, d.size), minOf(be, d.size))
            }
        } else if (p.proto == 17 && off + 8 <= d.size) {
            p.sport = u16(d, off); p.dport = u16(d, off + 2)
            p.hdrLen = 8; p.payload = maxOf(0, ipPayload - 8)
            if (p.sport in DNS_PORTS || p.dport in DNS_PORTS) p.dns = parseDns(d, off + 8, maxOf(off + 8, minOf(end, d.size)))
        } else if ((p.proto == 1 || p.proto == 58) && off + 4 <= d.size) {
            p.icmpType = u8(d, off); p.hdrLen = 8; p.payload = maxOf(0, ipPayload - 8)
        }
        return p
    }

    // ------------------------------------------------------------------ files
    class Frame(val ts: Double, val data: ByteArray, val linktype: Int, val wireLen: Int)

    fun readFrames(buf: ByteArray, limit: Int = Int.MAX_VALUE): List<Frame> {
        if (buf.size < 24) throw PcapException("file too short for a capture")
        val m = buf.copyOfRange(0, 4).joinToString("") { "%02x".format(it) }
        if (m == "0a0d0d0a") return pcapng(buf, limit)
        val le = m == "d4c3b2a1" || m == "4d3cb2a1"
        if (!le && m != "a1b2c3d4" && m != "a1b23c4d") throw PcapException("not a pcap or pcapng file")
        val nano = m == "4d3cb2a1" || m == "a1b23c4d"
        val bb = ByteBuffer.wrap(buf).order(if (le) ByteOrder.LITTLE_ENDIAN else ByteOrder.BIG_ENDIAN)
        val lt = bb.getInt(20) and 0x0FFFFFFF
        val div = if (nano) 1e9 else 1e6
        val out = ArrayList<Frame>()
        var off = 24
        while (off + 16 <= buf.size) {
            val sec = bb.getInt(off).toLong() and 0xFFFFFFFFL
            val frac = bb.getInt(off + 4).toLong() and 0xFFFFFFFFL
            val incl = bb.getInt(off + 8).toLong() and 0xFFFFFFFFL
            val orig = bb.getInt(off + 12)
            off += 16
            if (incl > 262144 || off + incl > buf.size) break
            out.add(Frame(sec + frac / div, buf.copyOfRange(off, off + incl.toInt()), lt, orig))
            off += incl.toInt()
            if (out.size >= limit) break
        }
        return out
    }

    private fun pcapng(buf: ByteArray, limit: Int): List<Frame> {
        val out = ArrayList<Frame>()
        var off = 0
        var bb = ByteBuffer.wrap(buf).order(ByteOrder.LITTLE_ENDIAN)
        val ifaces = ArrayList<Pair<Int, Double>>()
        while (off + 12 <= buf.size) {
            var btype = bb.getInt(off)
            if (btype == 0x0A0D0D0A) {
                val bom = buf.copyOfRange(off + 8, off + 12).joinToString("") { "%02x".format(it) }
                bb = ByteBuffer.wrap(buf).order(if (bom == "4d3c2b1a") ByteOrder.LITTLE_ENDIAN else ByteOrder.BIG_ENDIAN)
                ifaces.clear()
                btype = bb.getInt(off)
            }
            val blen = bb.getInt(off + 4)
            if (blen < 12 || off.toLong() + blen > buf.size) break
            val b0 = off + 8
            val bodyLen = blen - 12
            if (btype == 1 && bodyLen >= 8) {
                val lt = bb.getShort(b0).toInt() and 0xFFFF
                var div = 1e6
                var o = 8
                while (o + 4 <= bodyLen) {
                    val code = bb.getShort(b0 + o).toInt() and 0xFFFF
                    val ln = bb.getShort(b0 + o + 2).toInt() and 0xFFFF
                    if (code == 0) break
                    if (code == 9 && ln >= 1) {
                        val r = buf[b0 + o + 4].toInt() and 0xFF
                        div = if (r and 0x80 != 0) Math.pow(2.0, (r and 0x7F).toDouble()) else Math.pow(10.0, r.toDouble())
                    }
                    o += 4 + ((ln + 3) and 3.inv())
                }
                ifaces.add(lt to div)
            } else if (btype == 6 && bodyLen >= 20) {
                val iid = bb.getInt(b0)
                val th = bb.getInt(b0 + 4).toLong() and 0xFFFFFFFFL
                val tl = bb.getInt(b0 + 8).toLong() and 0xFFFFFFFFL
                val incl = bb.getInt(b0 + 12)
                val orig = bb.getInt(b0 + 16)
                val (lt, div) = if (iid in ifaces.indices) ifaces[iid] else (LT_ETHERNET to 1e6)
                val s = b0 + 20
                val e = minOf(s + incl, b0 + bodyLen)
                out.add(Frame(((th shl 32) or tl) / div, buf.copyOfRange(s, maxOf(s, e)), lt, orig))
            } else if (btype == 3 && bodyLen >= 4) {
                val orig = bb.getInt(b0)
                val lt = if (ifaces.isNotEmpty()) ifaces[0].first else LT_ETHERNET
                val s = b0 + 4
                out.add(Frame(0.0, buf.copyOfRange(s, minOf(s + orig, b0 + bodyLen)), lt, orig))
            }
            off += blen
            if (out.size >= limit) break
        }
        return out
    }

    fun readPcap(buf: ByteArray): List<Pkt> = readFrames(buf).map { parse(it.ts, it.data, it.linktype, it.wireLen) }
}
