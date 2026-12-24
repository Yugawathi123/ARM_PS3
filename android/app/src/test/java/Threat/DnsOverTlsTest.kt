package threat

import org.junit.Assert.assertArrayEquals
import org.junit.Test
import yuga.app.guard.DnsOverTls
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream

class DnsOverTlsTest {
    private val query = byteArrayOf(0x12, 0x34) + ByteArray(15)
    private val answer = byteArrayOf(0x12, 0x34) + ByteArray(20) { 7 }

    private fun framed(b: ByteArray) = byteArrayOf((b.size shr 8).toByte(), b.size.toByte()) + b

    @Test fun messagesAreLengthPrefixedBothWays() {
        val sent = ByteArrayOutputStream()
        val reply = DnsOverTls.exchange(ByteArrayInputStream(framed(answer)), sent, query, 0x1234)
        assertArrayEquals(framed(query), sent.toByteArray())
        assertArrayEquals(answer, reply)
    }

    @Test(expected = IllegalArgumentException::class) fun answerToAnotherLookupIsRejected() {
        DnsOverTls.exchange(ByteArrayInputStream(framed(answer)), ByteArrayOutputStream(), query, 0x9999)
    }

    @Test(expected = java.io.EOFException::class) fun closedConnectionFails() {
        DnsOverTls.exchange(ByteArrayInputStream(framed(answer).copyOf(5)), ByteArrayOutputStream(), query, 0x1234)
    }
}
