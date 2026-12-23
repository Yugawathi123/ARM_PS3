package threat.net

import org.json.JSONArray
import org.json.JSONObject
import threat.v2.PolicyV2
import threat.v2.SignalV2

/**
 * core/network/engine.py on the phone: capture -> flows -> behaviour rules + flow model -> policy per device -> template.
 * Same bundle as the Pi (net_v1.json is exported from the Python sources), same policy table (PolicyV2), and the
 * same rule: a detector that fails gives no evidence plus an INCONCLUSIVE floor, never risk.
 */

/** The flow model: 46 raw features (Flow.features order) -> 8 logits. ExecuTorch .pte on the phone, MlpScorer in tests. */
fun interface FlowScorer { fun logits(features: FloatArray): FloatArray }

/** The MLP from flow_v1 weights.json (same maths as core/network/model.py), for the JVM tests and a fallback. */
class MlpScorer(json: String) : FlowScorer {
    private val w = JSONObject(json).getJSONObject("weights")
    private fun vec(a: JSONArray) = FloatArray(a.length()) { a.getDouble(it).toFloat() }
    private val mean = vec(w.getJSONArray("mean"))
    private val std = vec(w.getJSONArray("std"))
    private val ports = vec(w.getJSONArray("ports"))
    private val layers = w.getJSONArray("layers").let { ls ->
        (0 until ls.length()).map { i ->
            val l = ls.getJSONObject(i)
            val m = l.getJSONArray("w")
            Array(m.length()) { r -> vec(m.getJSONArray(r)) } to vec(l.getJSONArray("b"))
        }
    }

    override fun logits(features: FloatArray): FloatArray {
        val x = FloatArray(features.size) { features[it].coerceIn(-1e9f, 1e12f) }
        val h0 = FloatArray(x.size + ports.size + 1)
        for (i in x.indices) {
            val z = (Math.signum(x[i].toDouble()) * Math.log1p(Math.abs(x[i].toDouble()))).toFloat()
            h0[i] = (z - mean[i]) / std[i]
        }
        var hit = 0f
        for (j in ports.indices) { val v = if (x[0] == ports[j]) 1f else 0f; h0[x.size + j] = v; hit += v }
        h0[x.size + ports.size] = 1f - hit
        var h = h0
        for ((li, layer) in layers.withIndex()) {
            val (wm, b) = layer
            val o = FloatArray(b.size)
            for (r in o.indices) {
                var s = 0.0
                val row = wm[r]
                for (c in h.indices) s += row[c].toDouble() * h[c]
                o[r] = (s + b[r]).toFloat().let { if (li < layers.size - 1) maxOf(it, 0f) else it }
            }
            h = o
        }
        return h
    }
}

/** Everything the network checker needs, from net_v1.json (ml/network_model/export_android.py). */
class NetBundle(json: String) {
    val cfg = JSONObject(json)
    val versions: JSONObject = cfg.getJSONObject("bundle_versions")
    private val feed = cfg.getJSONObject("feed")
    val rules = NetRules(cfg.getJSONObject("rules"), feed.getJSONArray("ips").strings().toHashSet(), feed.getString("name"))
    val policy = PolicyV2(versions.getString("policy"),
        cfg.getJSONObject("policy_group_of").let { o -> o.keys().asSequence().associateWith { o.getString(it) } })
    private val model = cfg.getJSONObject("model")
    val modelName: String = model.getString("name")
    val modelVersion: String = model.getString("version")
    val classes = model.getJSONArray("classes").strings()
    val temperature = model.getDouble("temperature")
    val thrFlag = model.getJSONObject("thresholds").getDouble("flag")
    val thrHigh = model.getJSONObject("thresholds").getDouble("high")
    val classText: Map<String, String> = model.getJSONObject("class_text").let { o -> o.keys().asSequence().associateWith { o.getString(it) } }
    private val ex = cfg.getJSONObject("explain")
    val headlines: Map<String, String> = ex.getJSONObject("headlines").let { o -> o.keys().asSequence().associateWith { o.getString(it) } }
    val unsupportedHeadline: String = ex.getString("unsupported")
    val defaults: Map<String, List<String>> = ex.getJSONObject("defaults").let { o -> o.keys().asSequence().associateWith { o.getJSONArray(it).strings() } }
    val actions: Map<String, JSONObject> = ex.getJSONArray("actions").let { a -> (0 until a.length()).associate { a.getJSONObject(it).let { j -> j.getString("id") to j } } }
    val maxCards = ex.getInt("max_cards")
    val maxReasons = ex.getInt("max_reasons")
    val severityOrder: Map<String, Int> = ex.getJSONObject("severity_order").let { o -> o.keys().asSequence().associateWith { o.getInt(it) } }

    fun actionText(id: String): String = actions[id]?.getString("text") ?: id
}

class NetText(val headline: String, val reasons: List<Pair<String, String>>, val actionIds: List<String>)

class NetAlert(val actor: String, val signals: List<NetSignal>, val policy: PolicyV2.Decision, val text: NetText)

class NetDetector(val id: String, val ok: Boolean, val error: String?, val ms: Double)

class NetReport(
    val packets: Int, val flows: Int, val arpPackets: Int, val devices: Int, val start: Double?, val end: Double?,
    val alerts: List<NetAlert>, val policy: PolicyV2.Decision, val text: NetText, val detectors: List<NetDetector>,
    val totalMs: Double, val error: String? = null,
) {
    val durationS get() = if (start != null && end != null) end - start else 0.0
}

class NetEngine(private val b: NetBundle, private val scorer: () -> FlowScorer?) {
    companion object {
        val VERDICT_RANK = mapOf("HIGH_RISK" to 0, "SUSPICIOUS" to 1, "INCONCLUSIVE" to 2, "SAFE_UNVERIFIED" to 3, "UNSUPPORTED_INPUT" to 4)
        /** explain_v2._one_line */
        fun oneLine(s: String) = s.split(Regex("\\s+")).filter { it.isNotEmpty() }.joinToString(" ").replace("<|", "< |").replace("|>", "| >")
    }

    /** Test hook: detector ids to fail on purpose (checks the INCONCLUSIVE floor). */
    var fail: Set<String> = emptySet()

    private fun <T> run(id: String, dets: MutableList<NetDetector>, fn: () -> T): T? {
        val t0 = System.nanoTime()
        return try {
            if (id in fail) throw IllegalStateException("injected failure (test)")
            fn().also { dets.add(NetDetector(id, true, null, (System.nanoTime() - t0) / 1e6)) }
        } catch (e: Throwable) {
            if (e is VirtualMachineError && e !is OutOfMemoryError) throw e
            dets.add(NetDetector(id, false, "${e.javaClass.simpleName}: ${e.message}".take(200), (System.nanoTime() - t0) / 1e6))
            null
        }
    }

    fun analyze(bytes: ByteArray): NetReport {
        val t0 = System.nanoTime()
        val pkts = try { NetPackets.readPcap(bytes) } catch (e: PcapException) { return unsupported(e.message ?: "unreadable", t0) }
        return analyzePackets(pkts, t0)
    }

    fun analyzePackets(pkts: List<Pkt>, t0: Long = System.nanoTime()): NetReport {
        val dets = ArrayList<NetDetector>()
        val failed = ArrayList<String>()
        val ft = run("flow_extraction", dets) { NetFlows.fromPackets(pkts) }
        if (ft == null) failed.add("flow_extraction")
        val flows = ft?.first ?: emptyList()
        val table = ft?.second
        val arp = table?.arp ?: emptyList()
        if (flows.isEmpty() && arp.isEmpty())
            return unsupported(if (failed.isNotEmpty()) "flow extraction failed" else "no IPv4/IPv6/ARP packets in the capture", t0)

        val sigs = run("net_rules", dets) { b.rules.signals(flows, arp) } ?: emptyList<NetSignal>().also { failed.add("net_rules") }
        val ml = run("flow_model", dets) { ml(flows) } ?: emptyList<NetSignal>().also { failed.add("flow_model") }

        val byActor = LinkedHashMap<String, MutableList<NetSignal>>()
        for (s in sigs + ml) byActor.getOrPut(s.actor) { ArrayList() }.add(s)
        val alerts = ArrayList<NetAlert>()
        for ((actor, ss) in byActor) {
            val pol = b.policy.decide(true, ss.map(::toV2), failed)
            if (pol.verdict == "SAFE_UNVERIFIED" && ss.none { it.severity == "low" }) continue
            alerts.add(NetAlert(actor, ss, pol, template(pol.verdict, ss)))
        }
        alerts.sortWith(compareBy({ VERDICT_RANK.getValue(it.policy.verdict) }, { it.actor }))
        val risky = alerts.filter { it.policy.verdict == "HIGH_RISK" || it.policy.verdict == "SUSPICIOUS" }
        val overall = risky.firstOrNull()?.policy ?: b.policy.decide(true, emptyList(), failed)
        val devices = HashSet<String>().apply { flows.forEach { add(it.src); add(it.dst) } }
        return NetReport(table?.nPackets ?: 0, flows.size, arp.size, devices.size, flows.minOfOrNull { it.first },
            flows.maxOfOrNull { it.last }, alerts, overall, template(overall.verdict, risky.firstOrNull()?.signals ?: emptyList()),
            dets, (System.nanoTime() - t0) / 1e6)
    }

    private fun toV2(s: NetSignal) = if (s.band != null)
        SignalV2(s.id, b.modelName, s.fact, modelVersion = b.modelVersion, calibratedScore = s.score, band = s.band)
    else SignalV2(s.id, "net_rules", s.fact, severity = s.severity)

    /** engine._ml: one ml.flow signal per initiating device with enough flagged connection attempts. */
    private fun ml(flows: List<Flow>): List<NetSignal> {
        val sc = scorer() ?: throw IllegalStateException("flow model not available")
        if (flows.isEmpty()) return emptyList()
        class Per { var high = 0; var flag = 0; var max = 0.0; val fam = LinkedHashMap<String, Int>() }
        val per = HashMap<String, Per>()
        for (f in flows) {
            val (s, fam, band) = score(sc.logits(FloatArray(46).also { a -> f.features().forEachIndexed { i, v -> a[i] = v.toFloat() } }))
            if (band == "none" || !f.attempt) continue
            val d = per.getOrPut(f.src) { Per() }
            if (band == "high") d.high++ else d.flag++
            d.max = maxOf(d.max, s)
            d.fam[fam] = (d.fam[fam] ?: 0) + 1
        }
        val c = b.rules.ml
        val out = ArrayList<NetSignal>()
        for (actor in per.keys.sorted()) {
            val d = per.getValue(actor)
            val n = d.high + d.flag
            val band = if (d.high >= c.getInt("min_high_flows")) "high" else if (n >= c.getInt("min_flag_flows")) "flag" else continue
            var top = ""; var topN = -1
            for ((k, v) in d.fam) if (v > topN) { top = k; topN = v }
            val fact = c.getString("fact").replace("{n}", n.toString()).replace("{actor}", actor)
                .replace("{family}", b.classText[top] ?: top)
            out.add(NetSignal("ml.flow", null, fact, actor, "", n, band, Math.round(d.max * 1e4) / 1e4, top))
        }
        return out
    }

    /** model.score for one row: (attack score, most likely attack family, band). */
    fun score(logits: FloatArray): Triple<Double, String, String> {
        val z = DoubleArray(logits.size) { logits[it] / b.temperature }
        val mx = z.max()
        val e = DoubleArray(z.size) { Math.exp(z[it] - mx) }
        val sum = e.sum()
        val s = 1.0 - e[0] / sum
        var best = 1
        for (i in 2 until z.size) if (z[i] > z[best]) best = i
        val band = if (s >= b.thrHigh) "high" else if (s >= b.thrFlag) "flag" else "none"
        return Triple(s, b.classes[best], band)
    }

    /** explain_v2.template + cards for a network evidence object. */
    fun template(verdict: String, signals: List<NetSignal>): NetText {
        val h = b.headlines[verdict] ?: return NetText(b.unsupportedHeadline, emptyList(), emptyList())
        val cards = ArrayList<Pair<String, String>>()
        if (verdict == "HIGH_RISK" || verdict == "SUSPICIOUS") {
            val seen = HashSet<String>()
            for (s in signals.filter { it.id.isNotEmpty() && it.fact.isNotEmpty() }
                .sortedBy { b.severityOrder[it.severity ?: it.band] ?: 9 }) {
                if (seen.add(s.id)) cards.add(s.id to oneLine(s.fact))
            }
        }
        return NetText(h, cards.take(b.maxCards).take(b.maxReasons), b.defaults[verdict] ?: emptyList())
    }

    private fun unsupported(why: String, t0: Long): NetReport {
        val pol = b.policy.decide(false)
        return NetReport(0, 0, 0, 0, null, null, emptyList(), pol, template(pol.verdict, emptyList()), emptyList(),
            (System.nanoTime() - t0) / 1e6, why)
    }
}
