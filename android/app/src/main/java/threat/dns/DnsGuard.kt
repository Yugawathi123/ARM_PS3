package threat.dns

import org.json.JSONArray
import org.json.JSONObject
import threat.net.Cidr
import threat.net.IpText
import threat.v2.Brands
import threat.v2.EngineAssets
import threat.v2.UrlInfo
import threat.v2.UrlNorm
import threat.v2.llm.ExplainV2
import threat.v2.llm.Explanation
import threat.v2.llm.LlmEvidence
import threat.v2.llm.Signal

/**
 * Port of core/network/dns_guard.py (parity: EngineDnsParityTest on artifacts/android/dns_goldens.json).
 * One call per DNS lookup seen by the DNS-only VPN. Keeps per-app state; not thread-safe (the VPN uses one thread).
 * Only domain names (and answer addresses for the hijack check) are used: never traffic content.
 */
data class DnsEvent(
    val tMs: Long, val uid: Int?, val app: String, val qname: String, val qtype: String = "A",
    val rcode: String = "NOERROR", val answers: List<String> = emptyList(), val resolver: String? = null,
    val network: String? = null, val networkOpen: Boolean? = null,
) {
    companion object {
        fun fromJson(o: JSONObject) = DnsEvent(
            o.getLong("t_ms"), if (o.isNull("uid")) null else o.getInt("uid"), o.optString("app", ""),
            o.getString("qname"), o.optString("qtype", "A"), o.optString("rcode", "NOERROR"),
            o.optJSONArray("answers")?.let { a -> (0 until a.length()).map { a.getString(it) } } ?: emptyList(),
            if (o.isNull("resolver")) null else o.optString("resolver"),
            if (o.isNull("network")) null else o.optString("network"),
            if (!o.has("network_open") || o.isNull("network_open")) null else o.getBoolean("network_open"))
    }
}

data class DnsSignal(val id: String, val detector: String, val fact: String, val severity: String? = null,
                     val band: String? = null, val score: Double? = null) {
    val level: String get() = severity ?: band ?: ""
}

data class DnsDetector(val id: String, val status: String, val error: String? = null)

data class DnsResult(
    val event: DnsEvent, val app: String, val qname: String, val domain: String, val skipped: Boolean,
    val signals: List<DnsSignal>, val detectors: List<DnsDetector>, val verdict: String, val ruleId: String,
    val ruleRow: Int, val counted: List<String>, val template: Explanation, val policyVersion: String,
) {
    val show: Boolean get() = verdict == "HIGH_RISK" || verdict == "SUSPICIOUS"
    fun llmEvidence() = LlmEvidence(verdict, signals.map { Signal(it.id, it.fact, it.severity, it.band) }, app)
}

/** The exported config (artifacts/android/dns_guard.json). */
class DnsGuardConfig(json: String) {
    val o = JSONObject(json)
    val cfg: JSONObject = o.getJSONObject("config")
    val schemaVersion: String = o.getString("schema_version")
    val version: String = cfg.getString("version")
    val ignoreSuffixes = cfg.getJSONArray("ignore_suffixes").strs()
    val ignoreQtypes = cfg.getJSONArray("ignore_qtypes").strs().toSet()
    val heartbeat = cfg.getJSONArray("heartbeat_domains").strs().map { it.lowercase() }.toSet()
    val brandBait = cfg.getJSONArray("brand_bait_words").strs()
    val minLabel = cfg.getJSONObject("dga").getInt("min_label_chars")
    private val b = cfg.getJSONObject("beaconing")
    val beaconMin = b.getInt("min_lookups"); val beaconSpanS = b.getDouble("min_span_s")
    val beaconMinGap = b.getDouble("min_interval_s"); val beaconMaxCv = b.getDouble("max_cv")
    val beaconHistory = b.getInt("history"); val beaconRepeatS = b.getDouble("repeat_after_s")
    val expectedLocal = cfg.getJSONObject("hijack").getJSONArray("expected_local_names").strs().toSet()
    val resolverMin = cfg.getJSONObject("resolver_change").getInt("min_events_before")
    val wifiRepeatS = cfg.getJSONObject("open_wifi").getDouble("repeat_after_s")
    val systemUids: Map<Int, String> = cfg.getJSONObject("system_uids").let { s -> s.keys().asSequence().associate { it.toInt() to s.getString(it) } }
    val lan = o.getJSONArray("lan_networks").strs().map { Cidr(it) }
    val medium = o.getJSONArray("medium").strs().toSet()
    val policyVersion: String = o.getJSONObject("policy").getString("version")
    val rows: Map<String, JSONObject> = o.getJSONObject("policy").getJSONArray("rows").let { r -> (0 until r.length()).associate { r.getJSONObject(it).let { x -> x.getString("id") to x } } }
    val debugTestDomains = o.getJSONArray("test_domains_debug").strs()

    companion object { fun JSONArray.strs() = (0 until length()).map { getString(it) } }
}

class DnsGuard(
    private val c: DnsGuardConfig,
    assets: EngineAssets,
    private val explain: ExplainV2,
    dnsLlmConfig: String,
    /** eTLD+1 -> calibrated probability; null = model unavailable (the dga_model detector then reports an error) */
    private val dga: ((String) -> Double)?,
    private val dgaFlag: Double, private val dgaHigh: Double,
    testDomains: Collection<String> = emptyList(),
) {
    private val WEAK = setOf("dns.beaconing", "dns.resolver_changed")
    private val norm = UrlNorm(assets)
    private val brands = Brands(assets, norm)
    private val feed = assets.feed
    private val testDomains = testDomains.map { it.lowercase() }.toSet()
    private val defaultsNetwork: Map<String, List<String>>
    /** Signals about the network rather than the app (open Wi-Fi, resolver change, redirected sites). */
    val networkLevel: Set<String>

    init {
        val cat = JSONObject(dnsLlmConfig).getJSONObject("catalog")
        defaultsNetwork = cat.getJSONObject("defaults_network").let { o -> o.keys().asSequence().associateWith { k -> o.getJSONArray(k).let { a -> (0 until a.length()).map { a.getString(it) } } } }
        networkLevel = cat.getJSONArray("network_level_signals").let { a -> (0 until a.length()).map { a.getString(it) }.toSet() }
    }

    private val seen = HashMap<String, HashSet<String>>()
    private val times = HashMap<Pair<String, String>, ArrayList<Long>>()
    private val beaconLast = HashMap<Pair<String, String>, Long>()
    private val resolvers = HashMap<String, Pair<String, Int>>()
    private val resolverAlerted = HashSet<Pair<String, String>>()
    private val wifiLast = HashMap<String, Long>()

    /** Forget per-app history (Guard turned off and on, or "clear"). */
    fun reset() { seen.clear(); times.clear(); beaconLast.clear(); resolvers.clear(); resolverAlerted.clear(); wifiLast.clear() }

    private fun ignored(q: String, qtype: String): Boolean {
        if (qtype in c.ignoreQtypes) return true
        if ('.' !in q.trim('.')) return true
        return c.ignoreSuffixes.any { q.endsWith(it) }
    }

    private fun isHeartbeat(q: String, etld1: String) = etld1 in c.heartbeat || c.heartbeat.any { q == it || q.endsWith(".$it") }

    fun isReserved(ip: String): Boolean {
        val b = IpText.parse(ip) ?: return false
        return c.lan.any { it.contains(b) }
    }

    private class Beacon(val n: Int, val everyS: Long, val spanMin: Long)

    private fun beacon(app: String, etld1: String, t: Long): Beacon? {
        val ts = times.getOrPut(app to etld1) { ArrayList() }
        ts.add(t)
        while (ts.size > c.beaconHistory) ts.removeAt(0)
        if (ts.size < c.beaconMin || (ts.last() - ts.first()) / 1000.0 < c.beaconSpanS) return null
        val gaps = (1 until ts.size).map { (ts[it] - ts[it - 1]) / 1000.0 }
        val med = Py.median(gaps)
        val mean = Py.fmean(gaps)
        val cv = if (mean > 0) Py.pstdev(gaps) / mean else 99.0
        if (med < c.beaconMinGap || cv > c.beaconMaxCv) return null
        val last = beaconLast[app to etld1]
        if (last != null && (t - last) / 1000.0 < c.beaconRepeatS) return null
        beaconLast[app to etld1] = t
        return Beacon(ts.size, Math.rint(med).toLong(), Math.rint((ts.last() - ts.first()) / 60000.0).toLong())
    }

    fun process(e: DnsEvent, fail: Set<String> = emptySet()): DnsResult {
        val q = e.qname.trim().lowercase().trimEnd('.')
        val qtype = e.qtype
        val app = e.app.ifEmpty { "unknown app" }
        val t = e.tMs
        val info: UrlInfo? = if (q.isNotEmpty()) norm.parse("http://$q/") else null
        val etld1 = if (info != null && info.valid && !info.isIp) info.etld1 else ""
        val signals = ArrayList<DnsSignal>()
        val detectors = ArrayList<DnsDetector>()

        fun <T> run(det: String, fn: () -> T): T? = try {
            if (det in fail) throw RuntimeException("forced failure (test)")
            fn().also { detectors.add(DnsDetector(det, "ok")) }
        } catch (ex: Exception) {
            detectors.add(DnsDetector(det, "error", ex.javaClass.simpleName)); null
        }

        val testHit = q in testDomains
        val skipped = etld1.isEmpty() || (ignored(q, qtype) && !testHit)
        if (!skipped) {
            val i = info!!
            val allowlisted = norm.isAllowlisted(i)
            val heartbeat = isHeartbeat(q, etld1)

            val hit = run("feed") {
                if (testHit) "test" else (feed ?: throw IllegalStateException("no feed")).lookup(i)
            }
            if (hit != null) signals.add(DnsSignal("dns.known_bad", "feed", if (hit == "test")
                "$app looked up $q, a test name on Expose's debug blocklist" else
                "$app looked up $q, which is on a list of known phishing sites", severity = "critical"))

            val p = run("dga_model") {
                val lab = i.label
                if (allowlisted || heartbeat || lab.codePointCount(0, lab.length) < c.minLabel) null
                else (dga ?: throw IllegalStateException("no DGA model"))(etld1)
            }
            if (p != null) {
                val band = if (p >= dgaHigh) "high" else if (p >= dgaFlag) "flag" else null
                if (band != null) signals.add(DnsSignal("ml.dga", "dga_model",
                    "$app looked up $etld1, a name that looks machine-generated (like the random domains malware uses)",
                    band = band, score = Math.round(p * 10000) / 10000.0))
            }

            val found = run("brands") { brands.match(i) }
            found?.firstOrNull()?.let { f ->
                // bait word, or written with swapped characters (amaz0n): the brand's own spelling is nowhere in the name
                val bait = c.brandBait.any { it in q } ||
                    brands.brands.none { br -> br.id == f.brandId && br.tokens.any { it.raw in q } }
                if ((f.check == "brand_lookalike_domain" || f.check == "brand_in_subdomain") && (f.how == "typo" || bait))
                    signals.add(DnsSignal("dns.brand_lookalike", "brands",
                        "$app looked up $q, which imitates ${f.brand} but is not its official site", severity = "medium"))
            }

            val b = run("beacon") { if (allowlisted || heartbeat) null else beacon(app, etld1, t) }
            if (b != null) signals.add(DnsSignal("dns.beaconing", "beacon",
                "$app looked up $etld1 ${b.n} times, about every ${b.everyS} seconds for ${b.spanMin} minutes, " +
                        "like a program checking in with a server", severity = "medium"))

            val h = run("hijack") {
                if (!allowlisted || q in c.expectedLocal || e.rcode != "NOERROR") null
                else e.answers.firstOrNull { isReserved(it) }
            }
            if (h != null) signals.add(DnsSignal("dns.hijack", "hijack",
                "the network's DNS answered $q with the local address $h; someone on this network may be redirecting websites",
                severity = "medium"))

            val set = seen.getOrPut(app) { HashSet() }
            val new = etld1 !in set
            set.add(etld1)
            if (new && signals.isNotEmpty()) signals.add(DnsSignal("dns.new_for_app", "history",
                "this is the first time $app looked up $etld1", severity = "low"))
        }

        val rc = run("resolver") {
            val net = e.network; val res = e.resolver
            if (net.isNullOrEmpty() || res.isNullOrEmpty()) null else {
                val prev = resolvers[net]
                if (prev == null || prev.first == res) { resolvers[net] = res to ((prev?.second ?: 0) + 1); null }
                else {
                    resolvers[net] = res to 1
                    if (prev.second >= c.resolverMin && (net to res) !in resolverAlerted) {
                        resolverAlerted.add(net to res); prev.first to res
                    } else null
                }
            }
        }
        if (rc != null) signals.add(DnsSignal("dns.resolver_changed", "resolver",
            "this network's DNS server changed from ${rc.first} to ${rc.second}", severity = "medium"))

        val w = run("wifi") {
            val net = e.network
            if (e.networkOpen != true || net.isNullOrEmpty()) false else {
                val last = wifiLast[net]
                if (last != null && (t - last) / 1000.0 < c.wifiRepeatS) false else { wifiLast[net] = t; true }
            }
        }
        if (w == true) signals.add(DnsSignal("dns.open_wifi", "wifi",
            "the phone is on a Wi-Fi network without a password; others on it may see or change unencrypted traffic",
            severity = "medium"))

        val (rid, counted) = decide(signals, detectors)
        val row = c.rows.getValue(rid)
        val verdict = row.getString("verdict")
        val ev = LlmEvidence(verdict, signals.map { Signal(it.id, it.fact, it.severity, it.band) })
        var tmpl = explain.template(ev)
        if (counted.isNotEmpty() && counted.all { it in networkLevel }) defaultsNetwork[verdict]?.let { tmpl = tmpl.copy(actionIds = it) }
        return DnsResult(e, app, q, etld1, skipped, signals, detectors, verdict, "dns.$rid", row.getInt("row"),
            counted, tmpl, c.policyVersion)
    }

    private fun decide(signals: List<DnsSignal>, detectors: List<DnsDetector>): Pair<String, List<String>> {
        val ids = signals.map { it.id }.toSet()
        val dga = signals.firstOrNull { it.id == "ml.dga" }
        if ("dns.known_bad" in ids) return "known_bad" to listOf("dns.known_bad")
        val ctx = setOf("dns.beaconing", "dns.new_for_app").intersect(ids)
        if (dga != null && dga.band == "high" && ctx.isNotEmpty()) return "dga_high_new_or_beacon" to (listOf("ml.dga") + ctx.sorted())
        // A timer or a changed DNS server happens on healthy phones: it never alerts alone, only as the second sign.
        val strong = ids.filter { it in c.medium && it !in WEAK }
        val model = dga != null && (dga.band == "high" || strong.isNotEmpty() || "dns.beaconing" in ids)
        if (strong.isNotEmpty() || model)
            return "one_medium" to (strong + ids.intersect(WEAK)).sorted() + (if (model) listOf("ml.dga") else emptyList())
        val errors = detectors.filter { it.status != "ok" }.map { it.id }
        if (errors.isNotEmpty()) return "detector_error" to errors
        return "nothing_found" to emptyList()
    }
}

/** Python statistics functions, same operation order. */
internal object Py {
    fun median(x: List<Double>): Double {
        val s = x.sorted(); val n = s.size
        return if (n % 2 == 1) s[n / 2] else (s[n / 2 - 1] + s[n / 2]) / 2.0
    }
    /** statistics.fmean: math.fsum(x) / n */
    fun fmean(x: List<Double>): Double = fsum(x) / x.size
    /** statistics.pstdev, via exact sums like CPython (Fraction-based); a fsum approximation is enough at 1e-12. */
    fun pstdev(x: List<Double>): Double {
        val m = fsum(x) / x.size
        return Math.sqrt(fsum(x.map { (it - m) * (it - m) }) / x.size)
    }
    /** Neumaier compensated sum (close to math.fsum for these small lists). */
    fun fsum(x: List<Double>): Double {
        var s = 0.0; var comp = 0.0
        for (v in x) { val t = s + v; comp += if (Math.abs(s) >= Math.abs(v)) (s - t) + v else (v - t) + s; s = t }
        return s + comp
    }
}
