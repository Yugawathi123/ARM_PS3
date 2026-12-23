package threat.net

import org.json.JSONArray
import org.json.JSONObject

/** One piece of network evidence (core/network/rules.py signal dict). ML signals carry band + score instead of severity. */
data class NetSignal(
    val id: String, val severity: String?, val fact: String, val actor: String, val target: String, val count: Int,
    val band: String? = null, val score: Double? = null, val family: String? = null,
)

/** CIDR membership on raw address bytes (IPv4 4 bytes, IPv6 16 bytes). */
class Cidr(text: String) {
    val bytes: ByteArray
    val prefix: Int
    init {
        val (a, p) = text.split("/").let { it[0] to it[1].toInt() }
        bytes = IpText.parse(a) ?: error("bad network $text")
        prefix = p
    }
    fun contains(b: ByteArray): Boolean {
        if (b.size != bytes.size) return false
        var bits = prefix
        for (i in b.indices) {
            if (bits <= 0) return true
            val mask = if (bits >= 8) 0xFF else (0xFF shl (8 - bits)) and 0xFF
            if ((b[i].toInt() and mask) != (bytes[i].toInt() and mask)) return false
            bits -= 8
        }
        return true
    }
}

/** Address text -> bytes without any DNS lookup (Python ipaddress.ip_address semantics for what our parser emits). */
object IpText {
    fun parse(s: String): ByteArray? = if (':' in s) v6(s) else v4(s)

    private fun v4(s: String): ByteArray? {
        val p = s.split(".")
        if (p.size != 4) return null
        val out = ByteArray(4)
        for (i in 0 until 4) {
            val x = p[i]
            if (x.isEmpty() || x.length > 3 || !x.all { it in '0'..'9' } || (x.length > 1 && x[0] == '0')) return null
            val v = x.toInt(); if (v > 255) return null
            out[i] = v.toByte()
        }
        return out
    }

    private fun v6(s0: String): ByteArray? {
        var s = s0
        var tail = ByteArray(0)
        val lastColon = s.lastIndexOf(':')
        if ('.' in s.substring(lastColon + 1)) {                // embedded IPv4 (::ffff:1.2.3.4)
            tail = v4(s.substring(lastColon + 1)) ?: return null
            s = s.substring(0, lastColon + 1) + "0:0"
        }
        val parts = s.split("::")
        if (parts.size > 2) return null
        fun groups(x: String) = if (x.isEmpty()) emptyList() else x.split(":")
        val head = groups(parts[0]); val back = if (parts.size == 2) groups(parts[1]) else emptyList()
        val missing = 8 - head.size - back.size
        if ((parts.size == 1 && missing != 0) || missing < 0) return null
        val all = head + List(if (parts.size == 2) missing else 0) { "0" } + back
        if (all.size != 8) return null
        val out = ByteArray(16)
        for (i in 0 until 8) {
            val g = all[i]
            if (g.isEmpty() || g.length > 4) return null
            val v = g.toIntOrNull(16) ?: return null
            out[2 * i] = (v shr 8).toByte(); out[2 * i + 1] = v.toByte()
        }
        if (tail.isNotEmpty()) System.arraycopy(tail, 0, out, 12, 4)
        return out
    }
}

class NetRules(private val c: JSONObject, private val feedIps: Set<String>, private val feedName: String) {
    private fun ints(k: String) = c.getJSONArray(k).let { a -> (0 until a.length()).map { a.getInt(it) }.toSet() }
    private val byId: Map<String, JSONObject> = c.getJSONArray("rules").let { a -> (0 until a.length()).associate { a.getJSONObject(it).let { r -> r.getString("id") to r } } }
    private val windowS = c.getDouble("window_s")
    private val windowText = c.get("window_s").toString()
    private val hopS = c.getDouble("hop_s")
    private val ignore = ints("ignore_ports")
    private val auth = ints("auth_ports")
    private val backdoor = ints("backdoor_ports")
    private val web = ints("web_ports")
    private val lan = c.getJSONArray("lan_networks").let { a -> (0 until a.length()).map { Cidr(a.getString(it)) } }
    private val group = c.getJSONArray("group_networks").let { a -> (0 until a.length()).map { Cidr(a.getString(it)) } }
    val ml: JSONObject = c.getJSONObject("ml")
    private val privCache = HashMap<String, Boolean>()

    companion object {
        val SERVICE = mapOf(21 to "FTP", 22 to "SSH", 23 to "Telnet", 25 to "SMTP", 110 to "POP3", 143 to "IMAP",
            445 to "Windows file sharing (SMB)", 993 to "IMAP", 995 to "POP3", 1433 to "SQL Server", 2323 to "Telnet",
            3306 to "MySQL", 3389 to "Remote Desktop", 5432 to "PostgreSQL", 5900 to "VNC remote desktop",
            8291 to "MikroTik router admin")
        val CLEARTEXT_HOW = mapOf("telnet" to "Telnet", "ftp_user" to "FTP", "http_basic" to "HTTP basic authentication")

        fun entropy(s: String): Double {
            if (s.isEmpty()) return 0.0
            val counts = LinkedHashMap<Int, Int>()
            s.codePoints().forEach { counts[it] = (counts[it] ?: 0) + 1 }
            val n = s.codePointCount(0, s.length).toDouble()
            var e = 0.0
            for (v in counts.values) { val p = v / n; e += p * (Math.log(p) / Math.log(2.0)) }
            return -e
        }

        fun baseDomain(name: String): String {
            val parts = name.split(".").filter { it.isNotEmpty() }
            if (parts.size >= 3 && parts.last().length == 2 && parts[parts.size - 2] in setOf("co", "com", "net", "org", "gov", "ac", "edu"))
                return parts.takeLast(3).joinToString(".")
            return parts.takeLast(2).joinToString(".")
        }

        /** Python round(x) on a float: half to even. */
        fun pyRound(x: Double) = Math.rint(x).toLong()
    }

    fun isPrivate(ip: String): Boolean = privCache.getOrPut(ip) {
        val b = IpText.parse(ip) ?: return@getOrPut true
        lan.any { it.contains(b) }
    }

    fun isGroup(ip: String): Boolean {
        val b = IpText.parse(ip) ?: return false
        if (group.any { it.contains(b) }) return true
        return b.size == 4 && (b[3].toInt() and 0xFF) == 0xFF && isPrivate(ip)
    }

    private fun fmt(r: JSONObject, vararg kv: Pair<String, Any>): String {
        var s = r.getString("fact")
        for ((k, v) in kv) s = s.replace("{$k}", v.toString())
        return s
    }

    private fun sig(r: JSONObject, sev: String, fact: String, actor: String, target: String, count: Int) =
        NetSignal(r.getString("id"), sev, fact, actor, target, count)

    fun windows(t0: Double, t1: Double): List<Double> {
        val out = ArrayList<Double>()
        var s = t0
        while (true) { out.add(s); if (s + windowS >= t1) return out; s += hopS }
    }

    private fun windowSignals(fl: List<Flow>): List<NetSignal> {
        val out = ArrayList<NetSignal>()
        val usable = fl.filter { it.attempt && !isGroup(it.dst) && it.dport !in ignore }

        // port scan
        var r = byId.getValue("net.port_scan")
        val ps = LinkedHashMap<Pair<String, String>, MutableList<Flow>>()
        for (f in usable) if (f.proto == 6 || f.proto == 17) ps.getOrPut(f.src to f.dst) { ArrayList() }.add(f)
        for (k in ps.keys.sortedWith(compareBy({ it.first }, { it.second }))) {
            val fs = ps.getValue(k)
            val (a, t) = k
            val ports = fs.map { it.dport }.toSet()
            val fail = fs.count { !it.answered }.toDouble() / fs.size
            if (ports.size >= r.getInt("min_ports") && fail >= r.getDouble("min_fail_ratio")) {
                val sev = if (ports.size >= r.getInt("severity_critical_at")) "critical" else r.getString("severity")
                out.add(sig(r, sev, fmt(r, "actor" to a, "n" to ports.size, "target" to t, "window" to windowText), a, t, ports.size))
            }
        }

        // host sweep
        r = byId.getValue("net.host_sweep")
        val hs = LinkedHashMap<Pair<String, String>, MutableList<Flow>>()
        for (f in usable) {
            val ping = (f.proto == 1 || f.proto == 58) && (8 in f.icmpTypes || 128 in f.icmpTypes)
            val key = if (ping) "ping" else f.dport.toString()
            if (f.proto == 6 || f.proto == 17 || ping) hs.getOrPut(f.src to key) { ArrayList() }.add(f)
        }
        for (k in hs.keys.sortedWith(compareBy({ it.first }, { it.second }))) {
            val fs = hs.getValue(k)
            val (a, port) = k
            val hosts = fs.map { it.dst }.toSet()
            val fail = fs.count { !it.answered }.toDouble() / fs.size
            if (hosts.size >= r.getInt("min_hosts") && fail >= r.getDouble("min_fail_ratio")) {
                val how = if (port == "ping") "with ping" else "on port $port"
                out.add(sig(r, r.getString("severity"), fmt(r, "actor" to a, "n" to hosts.size, "how" to how, "window" to windowText), a, how, hosts.size))
            }
        }

        // SYN flood
        r = byId.getValue("net.syn_flood")
        val sf = LinkedHashMap<Pair<String, Int>, MutableList<Flow>>()
        for (f in usable) if (f.halfOpen) sf.getOrPut(f.dst to f.dport) { ArrayList() }.add(f)
        for (k in sf.keys.sortedWith(compareBy({ it.first }, { it.second }))) {
            val fs = sf.getValue(k)
            if (fs.size >= r.getInt("min_half_open")) {
                val srcs = LinkedHashMap<String, Int>()
                for (f in fs) srcs[f.src] = (srcs[f.src] ?: 0) + 1
                var top = ""; var topN = -1
                for ((s, n) in srcs) if (n > topN) { top = s; topN = n }
                val single = topN >= 0.8 * fs.size
                val actor = if (single) top else k.first
                val frm = if (single) " from $top" else " from ${srcs.size} different addresses"
                out.add(sig(r, r.getString("severity"), fmt(r, "target" to k.first, "port" to k.second, "n" to fs.size,
                    "window" to windowText, "from_text" to frm), actor, k.first, fs.size))
            }
        }

        // brute force
        r = byId.getValue("net.brute_force")
        val bf = LinkedHashMap<Triple<String, String, Int>, MutableList<Flow>>()
        for (f in usable) if (f.proto == 6 && f.dport in auth) bf.getOrPut(Triple(f.src, f.dst, f.dport)) { ArrayList() }.add(f)
        for (k in bf.keys.sortedWith(compareBy({ it.first }, { it.second }, { it.third }))) {
            val fs = bf.getValue(k)
            if (fs.size >= r.getInt("min_attempts")) {
                val sev = if (fs.size >= r.getInt("severity_critical_at")) "critical" else r.getString("severity")
                out.add(sig(r, sev, fmt(r, "actor" to k.first, "n" to fs.size, "service" to (SERVICE[k.third] ?: "port ${k.third}"),
                    "target" to k.second, "window" to windowText), k.first, k.second, fs.size))
            }
        }

        // DNS tunnelling / DGA
        val rt = byId.getValue("net.dns_tunnel"); val rg = byId.getValue("net.dga")
        val longQ = LinkedHashMap<Pair<String, String>, MutableSet<String>>()
        val subs = LinkedHashMap<Pair<String, String>, MutableSet<String>>()
        val nx = LinkedHashMap<String, MutableSet<String>>()
        for (f in fl) for (d in f.dns) {
            val name = d.qname
            if (name.isEmpty() || name.endsWith(".local") || name.endsWith(".arpa")) continue
            val labels = name.split(".")
            val base = baseDomain(name)
            val sub = if (name.endsWith(base)) name.substring(0, name.length - base.length).trimEnd('.') else ""
            if (!d.isResponse) {
                val longest = labels.maxOfOrNull { it.length } ?: 0
                val rnd = labels.dropLast(2).any { it.length >= rt.getInt("random_label_len") && entropy(it) >= rt.getDouble("random_label_entropy") }
                if (longest >= rt.getInt("long_label") || name.length >= rt.getInt("long_name") || rnd)
                    longQ.getOrPut(f.src to base) { LinkedHashSet() }.add(name)
                if (sub.isNotEmpty()) subs.getOrPut(f.src to base) { LinkedHashSet() }.add(sub)
            } else if (d.rcode == 3) {
                val lab = if (labels.size >= 2) labels[labels.size - 2] else labels[0]
                if (lab.length >= rg.getInt("min_label_len") && entropy(lab) >= rg.getDouble("min_entropy"))
                    nx.getOrPut(f.src) { LinkedHashSet() }.add(name)
            }
        }
        val flagged = HashSet<Pair<String, String>>()
        for (k in longQ.keys.sortedWith(compareBy({ it.first }, { it.second }))) {
            val names = longQ.getValue(k)
            if (names.size >= rt.getInt("min_long_queries")) {
                flagged.add(k)
                out.add(sig(rt, rt.getString("severity"), fmt(rt, "actor" to k.first, "n" to names.size, "domain" to k.second), k.first, k.second, names.size))
            }
        }
        for (k in subs.keys.sortedWith(compareBy({ it.first }, { it.second }))) {
            val ss = subs.getValue(k)
            if (k !in flagged && ss.size >= rt.getInt("min_unique_subdomains"))
                out.add(sig(rt, rt.getString("severity"), fmt(rt, "actor" to k.first, "n" to ss.size, "domain" to k.second), k.first, k.second, ss.size))
        }
        for (a in nx.keys.sorted()) {
            val names = nx.getValue(a)
            if (names.size >= rg.getInt("min_nxdomain")) out.add(sig(rg, rg.getString("severity"), fmt(rg, "actor" to a, "n" to names.size), a, "", names.size))
        }

        // inbound Telnet (grouped by the LAN device)
        r = byId.getValue("net.inbound_telnet")
        val it2 = LinkedHashMap<String, MutableList<Flow>>()
        for (f in usable) if (f.proto == 6 && (f.dport == 23 || f.dport == 2323) && !isPrivate(f.src) && isPrivate(f.dst))
            it2.getOrPut(f.dst) { ArrayList() }.add(f)
        for (t in it2.keys.sorted()) {
            val fs = it2.getValue(t)
            if (fs.size >= r.getInt("min_attempts")) {
                val srcs = fs.map { it.src }.toSortedSet()
                val who = if (srcs.size == 1) srcs.first() else "${srcs.size} outside addresses"
                out.add(sig(r, r.getString("severity"), fmt(r, "actor" to who, "target" to t, "n" to fs.size), t, t, fs.size))
            }
        }
        return out
    }

    private fun captureSignals(flows: List<Flow>, arp: List<Pkt>): List<NetSignal> {
        val out = ArrayList<NetSignal>()
        // beaconing
        var r = byId.getValue("net.beaconing")
        val bc = LinkedHashMap<Triple<String, String, Int>, MutableList<Double>>()
        for (f in flows) if (f.attempt && (f.proto == 6 || f.proto == 17) && !isPrivate(f.dst) && f.dport !in setOf(53, 123, 5353) && f.dport !in ignore)
            bc.getOrPut(Triple(f.src, f.dst, f.dport)) { ArrayList() }.add(f.first)
        for (k in bc.keys.sortedWith(compareBy({ it.first }, { it.second }, { it.third }))) {
            val ts = bc.getValue(k).sorted()
            if (ts.size < r.getInt("min_connections") || ts.last() - ts.first() < r.getDouble("min_span_s")) continue
            val gaps = ts.zipWithNext { x, b -> b - x }
            var sum = 0.0; for (g in gaps) sum += g
            val mean = sum / gaps.size
            if (mean < r.getDouble("min_interval_s")) continue
            var sq = 0.0; for (g in gaps) sq += (g - mean) * (g - mean)
            val sd = if (gaps.size > 1) Math.sqrt(sq / (gaps.size - 1)) else 0.0
            if (sd / mean <= r.getDouble("max_cv")) {
                val sev = if (r.optBoolean("severity_medium_if_not_web") && k.third !in web) "medium" else r.getString("severity")
                out.add(sig(r, sev, fmt(r, "actor" to k.first, "target" to k.second, "port" to k.third, "interval" to pyRound(mean), "n" to ts.size), k.first, k.second, ts.size))
            }
        }
        // ARP spoofing
        r = byId.getValue("net.arp_spoof")
        val claims = LinkedHashMap<String, MutableSet<String>>()
        for (p in arp) if (p.src.isNotEmpty() && p.src != "0.0.0.0" && p.srcMac.isNotEmpty() && (p.arpOp == 2 || p.src == p.dst))
            claims.getOrPut(p.src) { HashSet() }.add(p.srcMac)
        for (ip in claims.keys.sorted()) {
            val macs = claims.getValue(ip).sorted()
            if (macs.size >= 2) out.add(sig(r, r.getString("severity"), fmt(r, "ip" to ip, "n" to macs.size, "macs" to macs.joinToString(", ")), ip, ip, macs.size))
        }
        // backdoor ports
        r = byId.getValue("net.backdoor_port")
        val seen = HashSet<String>()
        for (f in flows) if (f.proto == 6 && f.dport in backdoor && f.fwdBytes > 0 && f.bwdBytes > 0) {
            if (seen.add("${f.src}|${f.dst}|${f.dport}")) out.add(sig(r, r.getString("severity"), fmt(r, "actor" to f.src, "target" to f.dst, "port" to f.dport), f.src, f.dst, 1))
        }
        // cleartext logins
        r = byId.getValue("net.cleartext_login")
        val seen2 = HashSet<String>()
        for (f in flows) for (how in f.cleartext) {
            if (seen2.add("${f.src}|${f.dst}|$how")) out.add(sig(r, r.getString("severity"), fmt(r, "actor" to f.src, "target" to f.dst, "how" to CLEARTEXT_HOW.getValue(how)), f.src, f.dst, 1))
        }
        // offline IP feed
        r = byId.getValue("net.feed_ip")
        if (feedIps.isNotEmpty()) {
            val seen3 = HashSet<String>()
            for (f in flows) for ((ip, actor) in listOf(f.dst to f.src, f.src to f.dst)) {
                if (ip in feedIps && seen3.add("$actor|$ip")) out.add(sig(r, r.getString("severity"), fmt(r, "actor" to actor, "ip" to ip, "feed" to feedName), actor, ip, 1))
            }
        }
        return out
    }

    /** core/network/rules.signals: window rules (best window per rule/actor/target) then whole-capture rules. */
    fun signals(flows: List<Flow>, arp: List<Pkt>): List<NetSignal> {
        val best = LinkedHashMap<Triple<String, String, String>, NetSignal>()
        if (flows.isNotEmpty()) {
            val t0 = flows.minOf { it.first }; val t1 = flows.maxOf { it.last }
            val fs = flows.sortedBy { it.first }
            val firsts = fs.map { it.first }
            fun lower(x: Double): Int { var lo = 0; var hi = firsts.size; while (lo < hi) { val m = (lo + hi) ushr 1; if (firsts[m] < x) lo = m + 1 else hi = m }; return lo }
            for (ws in windows(t0, t1)) {
                val fl = fs.subList(lower(ws), lower(ws + windowS))
                if (fl.isEmpty()) continue
                for (s in windowSignals(fl)) {
                    val k = Triple(s.id, s.actor, s.target)
                    val prev = best[k]
                    if (prev == null || s.count > prev.count) best[k] = s
                }
            }
        }
        return best.values.toList() + captureSignals(flows, arp)
    }
}

internal fun JSONArray.strings() = (0 until length()).map { getString(it) }
