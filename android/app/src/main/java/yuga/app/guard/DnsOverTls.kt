package yuga.app.guard

import android.net.Network
import java.io.DataInputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingDeque
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Forwards other apps' DNS lookups over TLS (port 853) to the network's own DNS server, used only when Android itself
 * was encrypting lookups on that network (Private DNS active). The server's certificate is checked; if TLS does not
 * work, [query] returns null and the caller sends the lookup the plain way. Connections are reused.
 */
class DnsOverTls(private val protect: (Socket) -> Boolean) {
    private val idle = ConcurrentHashMap<InetAddress, LinkedBlockingDeque<SSLSocket>>()
    private val badUntil = ConcurrentHashMap<InetAddress, Long>()

    fun query(server: InetAddress, payload: ByteArray, id: Int, net: Network?): ByteArray? {
        if (System.currentTimeMillis() < (badUntil[server] ?: 0L)) return null
        val pool = idle.getOrPut(server) { LinkedBlockingDeque(MAX_IDLE) }
        // A reused connection may have been closed by the server: then try once more on a new one
        pool.pollFirst()?.let { s -> attempt(s, pool, payload, id)?.let { return it } }
        val reply = runCatching { connect(server, net) }.getOrNull()?.let { attempt(it, pool, payload, id) }
        if (reply == null) badUntil[server] = System.currentTimeMillis() + RETRY_MS
        return reply
    }

    private fun attempt(s: SSLSocket, pool: LinkedBlockingDeque<SSLSocket>, payload: ByteArray, id: Int): ByteArray? = try {
        val reply = exchange(s.inputStream, s.outputStream, payload, id)
        if (!pool.offerFirst(s)) s.close()
        reply
    } catch (_: Exception) { runCatching { s.close() }; null }

    private fun connect(server: InetAddress, net: Network?): SSLSocket {
        val sock = Socket()
        try {
            sock.bind(InetSocketAddress(0))
            check(protect(sock)) { "socket not protected" }
            net?.bindSocket(sock)
            sock.connect(InetSocketAddress(server, PORT), CONNECT_MS)
            val tls = (SSLSocketFactory.getDefault() as SSLSocketFactory).createSocket(sock, server.hostAddress, PORT, true) as SSLSocket
            tls.sslParameters = tls.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
            tls.soTimeout = READ_MS
            tls.startHandshake()
            return tls
        } catch (e: Exception) { runCatching { sock.close() }; throw e }
    }

    /** New network or Guard off: drop every connection. */
    fun close() {
        for (p in idle.values) while (true) { val s = p.pollFirst() ?: break; runCatching { s.close() } }
        idle.clear(); badUntil.clear()
    }

    companion object {
        private const val PORT = 853
        private const val CONNECT_MS = 1500
        private const val READ_MS = 4000
        private const val RETRY_MS = 60_000L
        private const val MAX_IDLE = 4

        /** One DNS message each way, each prefixed by its 2-byte length (RFC 7858 / RFC 1035 4.2.2). */
        fun exchange(input: InputStream, output: OutputStream, payload: ByteArray, id: Int): ByteArray {
            val msg = ByteArray(payload.size + 2)
            msg[0] = (payload.size shr 8).toByte(); msg[1] = payload.size.toByte()
            payload.copyInto(msg, 2)
            output.write(msg); output.flush()
            val data = DataInputStream(input)
            val reply = ByteArray(data.readUnsignedShort())
            data.readFully(reply)
            require(reply.size >= 12 && ((reply[0].toInt() and 0xff) shl 8 or (reply[1].toInt() and 0xff)) == id) { "not our answer" }
            return reply
        }
    }
}
