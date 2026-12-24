package threat

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test
import threat.dns.DnsPacket

/** DNS-only VPN packet handling: parse a query, build replies with correct IP/UDP checksums, read answers. */
class DnsPacketTest {
    private fun hex(s: String) = s.replace(" ", "").chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    // query for www.example.com A, id 0x1234, RD
    private val dns = hex("1234 0100 0001 0000 0000 0000 03777777 076578616d706c65 03636f6d 00 0001 0001")

    private fun ipv4(payload: ByteArray): ByteArray {
        val src = byteArrayOf(10, 111, 222.toByte(), 1); val dst = byteArrayOf(10, 111, 222.toByte(), 2)
        val q = DnsPacket.Udp(false, dst, src, 53, 40000, payload)       // "reply" from src to dst = a query dst -> src
        return DnsPacket.wrapReply(q, payload)
    }

    @Test fun parsesQueryInsideIpv4() {
        val pkt = ipv4(dns)
        val u = DnsPacket.parseUdp(pkt)!!
        assertEquals(40000, u.srcPort); assertEquals(53, u.dstPort)
        val q = DnsPacket.parseQuery(u.payload)!!
        assertEquals("www.example.com", q.qname); assertEquals(1, q.qtype); assertEquals(0x1234, q.id)
        // the IPv4 header checksum verifies to 0, and the UDP checksum over the pseudo-header too
        assertEquals(0, DnsPacket.checksum(pkt, 0, 20, 0))
        val pseudo = 0x0a6f + 0xde02 + 0x0a6f + 0xde01 + 17 + (8 + dns.size)
        assertEquals(0, DnsPacket.checksum(pkt, 20, 8 + dns.size, pseudo))
    }

    @Test fun nxdomainReplyKeepsIdAndQuestion() {
        val q = DnsPacket.parseQuery(dns)!!
        val r = DnsPacket.reply(dns, q, 3)
        val a = DnsPacket.parseAnswer(r)!!
        assertEquals(3, a.rcode); assertEquals(emptyList<String>(), a.addresses)
        assertArrayEquals(dns.copyOfRange(0, 2), r.copyOfRange(0, 2))
        assertNull(DnsPacket.parseQuery(r))                     // a reply is never taken for a query
    }

    @Test fun readsCompressedAnswers() {
        // response: question www.example.com A; answers: pointer to name, A 93.184.215.14; AAAA 2606:2800::1
        val r = hex("1234 8180 0001 0002 0000 0000 03777777 076578616d706c65 03636f6d 00 0001 0001" +
                "c00c 0001 0001 00000e10 0004 5db8d70e" +
                "c00c 001c 0001 00000e10 0010 26062800000000000000000000000001")
        val a = DnsPacket.parseAnswer(r)!!
        assertEquals(0, a.rcode)
        assertEquals(listOf("93.184.215.14", "2606:2800:0:0:0:0:0:1"), a.addresses)
    }

    @Test fun ipv6RoundTrip() {
        val src = ByteArray(16).also { it[0] = 0xfd.toByte(); it[15] = 1 }
        val dst = ByteArray(16).also { it[0] = 0xfd.toByte(); it[15] = 2 }
        val pkt = DnsPacket.wrapReply(DnsPacket.Udp(true, dst, src, 53, 5353, dns), dns)
        val u = DnsPacket.parseUdp(pkt)!!
        assertEquals("www.example.com", DnsPacket.parseQuery(u.payload)!!.qname)
        var pseudo = 0
        for (b in listOf(src, dst)) for (i in 0 until 16 step 2) pseudo += ((b[i].toInt() and 0xff) shl 8) or (b[i + 1].toInt() and 0xff)
        assertEquals(0, DnsPacket.checksum(pkt, 40, 8 + dns.size, pseudo + 17 + 8 + dns.size))
    }

    @Test fun rejectsLoopsAndGarbage() {
        val loop = hex("0001 0100 0001 0000 0000 0000 c00c 0001 0001")
        assertNull(DnsPacket.parseQuery(loop))
        assertNull(DnsPacket.parseUdp(byteArrayOf(0x45, 0, 0)))
        assertNull(DnsPacket.parseQuery(ByteArray(5)))
        assertNotNull(DnsPacket.parseUdp(ipv4(dns)))
    }
}
