package yuga.app.guard

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Handler
import android.os.Looper
import android.net.VpnService
import android.net.wifi.WifiInfo
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import android.util.Log
import threat.dns.DnsEvent
import threat.dns.DnsPacket
import yuga.app.YugaApp
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.Executors
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

/**
 * DNS Guard (prompt Level 2): a DNS-only VPN. The tunnel routes one virtual DNS address (IPv4 and IPv6), so only DNS
 * lookups enter it; all other traffic goes straight to the network as before and is never seen. Each lookup is sent on
 * to the current network's own DNS server over a protected socket (bound to that network, outside the tunnel), the
 * answer goes back to the app, and only then is the name checked (GuardRuntime), so checking never slows a lookup.
 * The app itself is excluded from the tunnel and opens no connection of its own: the only sockets here carry other
 * apps' DNS lookups. No TLS interception, no certificates, no content: names and answer addresses only.
 * Off by default; started only from the Network tab switch (or by Android's Always-on VPN if the user sets that up).
 */
class DnsVpnService : VpnService() {
    companion object {
        const val ACTION_START = "yuga.guard.START"
        const val ACTION_STOP = "yuga.guard.STOP"
        const val V4_ADDR = "10.111.222.1"
        const val V4_DNS = "10.111.222.2"
        const val V6_ADDR = "fd00:7975:6761::1"
        const val V6_DNS = "fd00:7975:6761::2"
        private const val TIMEOUT_MS = 4000
        private const val TAG = "YUGA_GUARD"
        private val OWN = setOf(V4_ADDR, V4_DNS, "fd00:7975:6761:0:0:0:0:1", "fd00:7975:6761:0:0:0:0:2")

        fun start(ctx: Context) {
            val i = Intent(ctx, DnsVpnService::class.java).setAction(ACTION_START)
            if (Build.VERSION.SDK_INT >= 26) ctx.startForegroundService(i) else ctx.startService(i)
        }
        fun stop(ctx: Context) {
            ctx.startService(Intent(ctx, DnsVpnService::class.java).setAction(ACTION_STOP))
        }
    }

    private val rt get() = (application as YugaApp).container.guard
    private var tun: ParcelFileDescriptor? = null
    private var reader: Thread? = null
    private var out: FileOutputStream? = null
    private var pool: ThreadPoolExecutor? = null
    private lateinit var cm: ConnectivityManager

    /** The real network under the tunnel. One object, so a lookup never pairs one network's name with another's server. */
    private data class Upstream(val network: Network?, val dns: List<InetAddress>, val label: String?, val open: Boolean?,
                                /** Android was encrypting lookups here (Private DNS active): the Guard then does too. */
                                val encrypt: Boolean)
    @Volatile private var up = Upstream(null, emptyList(), null, null, false)
    private val tls = DnsOverTls { protect(it) }

    private fun label(network: Network, nc: NetworkCapabilities?) = (when {
        nc?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true -> "wifi:"
        nc?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true -> "mobile:"
        else -> "net:"
    }) + network.networkHandle.toString(16)

    private fun openWifi(nc: NetworkCapabilities?): Boolean? =
        if (nc?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true && Build.VERSION.SDK_INT >= 31)
            (nc.transportInfo as? WifiInfo)?.let { it.currentSecurityType == WifiInfo.SECURITY_TYPE_OPEN } else null

    private val netCb = object : ConnectivityManager.NetworkCallback() {
        override fun onLinkPropertiesChanged(network: Network, lp: LinkProperties) {
            if (isVpn(network)) return                                 // never our own tunnel (that would loop)
            if (network != up.network) tls.close()
            val nc = cm.getNetworkCapabilities(network)
            up = Upstream(network, lp.dnsServers.filter { !it.isLoopbackAddress && it.hostAddress !in OWN }, label(network, nc),
                openWifi(nc), Build.VERSION.SDK_INT >= 28 && lp.isPrivateDnsActive)
            Log.i(TAG, "network ${lp.interfaceName}: ${up.dns.size} DNS servers, private DNS ${up.encrypt}")
            val priv = if (Build.VERSION.SDK_INT >= 28 && lp.isPrivateDnsActive) lp.privateDnsServerName else null
            rt.network(up.label, up.dns.firstOrNull()?.hostAddress, priv)
        }
        override fun onCapabilitiesChanged(network: Network, nc: NetworkCapabilities) {
            // only details of the network whose servers we already hold; a new one arrives with its link properties
            if (nc.hasTransport(NetworkCapabilities.TRANSPORT_VPN) || network != up.network) return
            up = up.copy(label = label(network, nc), open = openWifi(nc))
            rt.network(up.label, up.dns.firstOrNull()?.hostAddress, rt.state.value.privateDns)
        }
        override fun onLost(network: Network) {
            if (network == up.network) up = Upstream(null, emptyList(), null, null, false)
        }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        Log.i(TAG, "start command ${intent?.action}")
        if (intent?.action == ACTION_STOP) { shutdown(null); return START_NOT_STICKY }
        goForeground()
        if (prepare(this) != null) { shutdown("VPN permission not granted"); return START_NOT_STICKY }
        if (tun == null) runCatching { startTunnel() }.onFailure { Log.w(TAG, "tunnel failed", it); shutdown("Could not start: ${it.message}") }
        return START_STICKY
    }

    private fun goForeground() {
        val stop = PendingIntent.getService(this, 1, Intent(this, DnsVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE)
        val n = rt.notifier.status(stop)
        // specialUse (Android 14+): "systemExempted" would also require exact-alarm permissions, which Expose does not need
        if (Build.VERSION.SDK_INT >= 34) startForeground(GuardNotifier.ID_STATUS, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        else startForeground(GuardNotifier.ID_STATUS, n)
    }

    private fun startTunnel() {
        cm = getSystemService(ConnectivityManager::class.java)
        val b = Builder().setSession("Expose DNS Guard").setMtu(1500).setBlocking(false)
            .addAddress(V4_ADDR, 32).addDnsServer(V4_DNS).addRoute(V4_DNS, 32)
            .addAddress(V6_ADDR, 128).addDnsServer(V6_DNS).addRoute(V6_DNS, 128)
            .addDisallowedApplication(packageName)                    // Expose's own traffic never enters the tunnel
        if (Build.VERSION.SDK_INT >= 22) b.setUnderlyingNetworks(null)  // follow the default network (metered etc.)
        val fd = b.establish() ?: error("VPN not allowed")
        tun = fd
        out = FileOutputStream(fd.fileDescriptor)
        pool = ThreadPoolExecutor(8, 8, 30, TimeUnit.SECONDS, java.util.concurrent.LinkedBlockingQueue(512),
            { r -> Thread(r, "dns-forward").apply { isDaemon = true } }, ThreadPoolExecutor.DiscardOldestPolicy())
            .apply { allowCoreThreadTimeOut(true) }
        // The real network under the tunnel: the best non-VPN network (= the system default). The plain default-network
        // callback can report the VPN itself, and forwarding to our own DNS address would loop.
        if (Build.VERSION.SDK_INT >= 31) cm.registerBestMatchingNetworkCallback(NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET).addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build(),
            netCb, Handler(Looper.getMainLooper()))
        else cm.registerDefaultNetworkCallback(netCb)
        running = true
        rt.started()
        Log.i(TAG, "tunnel up")
        reader = Thread({ readLoop(fd) }, "dns-tun").apply { isDaemon = true; start() }
    }

    @Volatile private var running = false

    /** Non-blocking reads with poll(1 s): a blocked read() would keep the tunnel alive after "Turn off". */
    private fun readLoop(fd: ParcelFileDescriptor) {
        val pfd = StructPollfd().apply { this.fd = fd.fileDescriptor; events = OsConstants.POLLIN.toShort() }
        val buf = ByteArray(32767)
        while (running) {
            try {
                if (Os.poll(arrayOf(pfd), 1000) <= 0) continue
                val n = Os.read(fd.fileDescriptor, buf, 0, buf.size)
                if (n <= 0) continue
                val u = DnsPacket.parseUdp(buf, n) ?: continue           // TCP (e.g. a DNS-over-TLS probe) is ignored
                if (u.dstPort != 53) continue
                val q = DnsPacket.parseQuery(u.payload) ?: continue
                val t = System.currentTimeMillis()
                pool?.execute { handle(u, q, t) }
            } catch (e: ErrnoException) {
                if (e.errno == OsConstants.EAGAIN || e.errno == OsConstants.EINTR) continue
                break                                                     // tunnel closed
            } catch (_: Exception) { break }
        }
    }

    private fun write(p: ByteArray) {
        val o = out ?: return
        synchronized(o) { runCatching { o.write(p) } }
    }

    private fun isVpn(n: Network) = runCatching { cm.getNetworkCapabilities(n)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) }.getOrNull() == true

    private fun owner(u: DnsPacket.Udp): Int? {
        if (Build.VERSION.SDK_INT < 29) return null
        return runCatching {
            cm.getConnectionOwnerUid(OsConstants.IPPROTO_UDP, InetSocketAddress(InetAddress.getByAddress(u.src), u.srcPort),
                InetSocketAddress(InetAddress.getByAddress(u.dst), u.dstPort))
        }.getOrNull()?.takeIf { it >= 0 }
    }

    private fun handle(u: DnsPacket.Udp, q: DnsPacket.Query, t: Long) {
        val uid = owner(u)
        var rcode = "SERVFAIL"
        var answers: List<String> = emptyList()
        val net = up
        val servers = net.dns
        if (rt.isBlocked(q.qname)) {
            write(DnsPacket.wrapReply(u, DnsPacket.reply(u.payload, q, 3)))
            rcode = "NXDOMAIN"
        } else {
            val reply = forward(u.payload, q.id, net)
            if (reply != null) {
                write(DnsPacket.wrapReply(u, reply))
                DnsPacket.parseAnswer(reply)?.let { a -> rcode = DnsPacket.RCODES[a.rcode] ?: "RCODE${a.rcode}"; answers = a.addresses }
            } else write(DnsPacket.wrapReply(u, DnsPacket.reply(u.payload, q, 2)))
        }
        val app = rt.appFor(uid)
        rt.onLookup(DnsEvent(t, uid, app.label, q.qname, DnsPacket.QTYPES[q.qtype] ?: "TYPE${q.qtype}", rcode, answers,
            servers.firstOrNull()?.hostAddress, net.label, net.open), app)
    }

    /** Sends one lookup to the network's DNS servers in turn (protected socket, bound to that network). */
    private fun forward(payload: ByteArray, id: Int, from: Upstream): ByteArray? {
        val net = from.network
        val servers = from.dns
        if (from.encrypt) for (s in servers.take(3)) tls.query(s, payload, id, net)?.let { return it }
        for (s in servers.take(3)) {
            try {
                DatagramSocket().use { sock ->
                    protect(sock)
                    net?.bindSocket(sock)
                    sock.soTimeout = TIMEOUT_MS
                    sock.send(DatagramPacket(payload, payload.size, InetSocketAddress(s, 53)))
                    val buf = ByteArray(4096)
                    val deadline = System.currentTimeMillis() + TIMEOUT_MS
                    while (System.currentTimeMillis() < deadline) {
                        val p = DatagramPacket(buf, buf.size)
                        sock.receive(p)
                        if (p.length >= 12 && ((buf[0].toInt() and 0xff) shl 8 or (buf[1].toInt() and 0xff)) == id)
                            return buf.copyOf(p.length)
                    }
                }
            } catch (_: Exception) { /* next server */ }
        }
        return null
    }

    private fun shutdown(error: String?) {
        Log.i(TAG, "stopping" + (error?.let { ": $it" } ?: ""))
        running = false
        reader?.let { runCatching { it.join(1500) } }; reader = null
        runCatching { cm.unregisterNetworkCallback(netCb) }
        pool?.shutdownNow(); pool = null
        tls.close()
        runCatching { tun?.close() }; tun = null; out = null
        rt.stopped(error)
        if (Build.VERSION.SDK_INT >= 24) stopForeground(STOP_FOREGROUND_REMOVE) else @Suppress("DEPRECATION") stopForeground(true)
        stopSelf()
    }

    override fun onRevoke() {
        // The user (or another VPN) took the VPN away: do not turn the Guard back on at the next app start.
        (application as YugaApp).container.prefs.edit().putBoolean("guard_on", false).apply()
        shutdown("Another VPN was turned on, or the VPN was turned off in Settings")
    }
    override fun onDestroy() { if (tun != null) shutdown(null); super.onDestroy() }
}
