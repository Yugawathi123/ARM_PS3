package threat.net

import threat.net.NetPackets.ACK
import threat.net.NetPackets.FIN
import threat.net.NetPackets.PSH
import threat.net.NetPackets.RST
import threat.net.NetPackets.SYN
import threat.net.NetPackets.URG

/**
 * core/network/flows.py: bidirectional flows with CICFlowMeter-style features (same definitions, same quirks, same
 * order of floating-point operations, so the 46 features equal Python's on the test captures).
 */
class RunStat {
    var n = 0; var s = 0.0; var mn = 0.0; var mx = 0.0; var mean = 0.0; var m2 = 0.0
    fun add(x: Double) {
        n++; s += x
        if (n == 1) { mn = x; mx = x } else { mn = minOf(mn, x); mx = maxOf(mx, x) }
        val d = x - mean
        mean += d / n
        m2 += d * (x - mean)
    }
    fun std() = if (n > 1) Math.sqrt(m2 / (n - 1)) else 0.0
    fun avg() = if (n > 0) s / n else 0.0
}

class Flow(val src: String, val sport: Int, val dst: String, val dport: Int, val proto: Int, val first: Double) {
    var last = first
    var fwdN = 0; var bwdN = 0
    val fwdLen = RunStat(); val bwdLen = RunStat(); val allLen = RunStat()
    val iat = RunStat(); val fwdIat = RunStat(); val bwdIat = RunStat()
    var lastFwd = -1.0; var lastBwd = -1.0
    val flags = intArrayOf(0, 0, 0, 0, 0, 0)            // FIN SYN RST PSH ACK URG
    var initWinFwd = -1; var initWinBwd = -1
    var actDataFwd = 0
    var fwdBytes = 0L; var bwdBytes = 0L
    var closedBy = ""
    var synOnly = true
    var rstBack = false
    var attempt = true
    var fwdSyn = false; var fwdAck = false
    val icmpTypes = HashSet<Int>()
    val dns = ArrayList<Pkt.Dns>()
    val cleartext = sortedSetOf<String>()

    val halfOpen get() = proto == 6 && fwdSyn && !fwdAck
    val answered get() = bwdN > 0 && !rstBack

    fun add(p: Pkt, forward: Boolean) {
        val t = p.ts
        if (fwdN + bwdN > 0) iat.add((t - last) * 1e6)
        else if (p.proto == 6) attempt = (p.flags and (SYN or ACK)) == SYN
        last = t
        val n = p.payload
        allLen.add(n.toDouble())
        if (forward) {
            if (lastFwd >= 0) fwdIat.add((t - lastFwd) * 1e6)
            lastFwd = t
            fwdN++; fwdLen.add(n.toDouble()); fwdBytes += n
            if (n >= 1) actDataFwd++
            if (p.proto == 6 && initWinFwd < 0) initWinFwd = p.win
            if (p.proto == 6) { fwdSyn = fwdSyn || (p.flags and SYN != 0); fwdAck = fwdAck || (p.flags and ACK != 0) }
            if (p.proto != 6 || (p.flags and (SYN or ACK or RST or FIN)) != SYN || n != 0) synOnly = false
        } else {
            if (lastBwd >= 0) bwdIat.add((t - lastBwd) * 1e6)
            lastBwd = t
            bwdN++; bwdLen.add(n.toDouble()); bwdBytes += n
            if (p.proto == 6 && initWinBwd < 0) initWinBwd = p.win
            synOnly = false
            if (p.proto == 6 && p.flags and RST != 0) rstBack = true
        }
        if (p.proto == 6) {
            val bits = intArrayOf(FIN, SYN, RST, PSH, ACK, URG)
            for (i in bits.indices) if (p.flags and bits[i] != 0) flags[i]++
        }
        if (p.icmpType >= 0) icmpTypes.add(p.icmpType)
        p.dns?.let { dns.add(it) }
        if (p.cleartext.isNotEmpty()) cleartext.add(p.cleartext)
    }

    fun features(): DoubleArray {
        val durUs = (last - first) * 1e6
        val durS = durUs / 1e6
        val tot = fwdN + bwdN
        fun rate(x: Double) = if (durS > 0) x / durS else 0.0
        return doubleArrayOf(
            dport.toDouble(), durUs, fwdN.toDouble(), bwdN.toDouble(), fwdBytes.toDouble(), bwdBytes.toDouble(),
            fwdLen.mx, fwdLen.mn, fwdLen.avg(), fwdLen.std(),
            bwdLen.mx, bwdLen.mn, bwdLen.avg(), bwdLen.std(),
            rate((fwdBytes + bwdBytes).toDouble()), rate(tot.toDouble()), iat.avg(), iat.std(), iat.mx, iat.mn,
            fwdIat.s, fwdIat.avg(), fwdIat.std(), fwdIat.mx, fwdIat.mn,
            bwdIat.s, bwdIat.avg(), bwdIat.std(), bwdIat.mx, bwdIat.mn,
            rate(fwdN.toDouble()), rate(bwdN.toDouble()), allLen.mn, allLen.mx, allLen.avg(), allLen.std(),
            flags[0].toDouble(), flags[1].toDouble(), flags[2].toDouble(), flags[3].toDouble(), flags[4].toDouble(),
            flags[5].toDouble(),
            if (fwdN > 0) (bwdN / fwdN).toDouble() else 0.0,
            initWinFwd.toDouble(), initWinBwd.toDouble(), actDataFwd.toDouble(),
        )
    }
}

class FlowTable(private val timeout: Double = 120.0) {
    private val open = LinkedHashMap<List<Any>, Flow>()
    val arp = ArrayList<Pkt>()
    var nPackets = 0

    private fun key(p: Pkt): List<Any> {
        val a = p.src to p.sport; val b = p.dst to p.dport
        val aFirst = a.first < b.first || (a.first == b.first && a.second <= b.second)
        return if (aFirst) listOf(p.proto, a.first, a.second, b.first, b.second) else listOf(p.proto, b.first, b.second, a.first, a.second)
    }

    fun add(p: Pkt): List<Flow> {
        val done = ArrayList<Flow>()
        if (p.l3 == "arp") { arp.add(p); return done }
        if (p.l3 != "ip4" && p.l3 != "ip6") return done
        nPackets++
        val k = key(p)
        var f = open[k]
        if (f != null && p.ts - f.first > timeout) { f.closedBy = "timeout"; done.add(open.remove(k)!!); f = null }
        if (f == null) { f = Flow(p.src, p.sport, p.dst, p.dport, p.proto, p.ts); open[k] = f }
        val forward = p.src == f.src && p.sport == f.sport && p.dst == f.dst
        f.add(p, forward)
        if (p.proto == 6 && p.flags and FIN != 0) { f.closedBy = "fin"; done.add(open.remove(k)!!) }
        return done
    }

    fun flush(): List<Flow> = open.values.toList().also { open.clear() }
}

object NetFlows {
    /** core/network/flows.flows_from_packets: all flows, sorted by (first, src, sport, dst, dport). */
    fun fromPackets(pkts: List<Pkt>): Pair<List<Flow>, FlowTable> {
        val t = FlowTable()
        val out = ArrayList<Flow>()
        for (p in pkts) out.addAll(t.add(p))
        out.addAll(t.flush())
        return out.sortedWith(compareBy<Flow>({ it.first }, { it.src }, { it.sport }, { it.dst }, { it.dport })) to t
    }
}
