package threat

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import threat.net.MlpScorer
import threat.net.NetBundle
import threat.net.NetEngine
import threat.net.NetFlows
import threat.net.NetPackets
import java.io.File

/**
 * The Kotlin network checker (threat/net) against core/network (Python), on the synthetic captures and goldens
 * written by ml/network_model/export_android.py: every flow (5-tuple, counts, all 46 features), every rule signal
 * (id, severity, actor, target, count, fact text), the flow-model logits, every alert (verdict, signals, template
 * headline and actions) and the capture verdict. The flow model runs here as MlpScorer (the weights); the phone
 * runs flow_v1.pte through ExecuTorch, checked against the same numbers by export.py (rel < 1e-4).
 */
class EngineNetParityTest {
    private val dir = File("../android-assets")
    private fun txt(n: String) = File(dir, n).readText(Charsets.UTF_8)
    private val bundle = NetBundle(txt("net_v1.json"))
    private val mlp = MlpScorer(txt("flow_v1_weights.json"))
    private val engine = NetEngine(bundle) { mlp }
    private val gold = JSONObject(txt("net_goldens.json")).getJSONObject("scenarios")
    private fun cap(name: String) = File(dir, "net_captures/$name.pcap").readBytes()

    private fun close(a: Double, b: Double) = a == b || Math.abs(a - b) <= 1e-9 * maxOf(1.0, Math.abs(a), Math.abs(b))

    @Test fun flowsMatchPython() {
        val bad = ArrayList<String>()
        var nFlows = 0
        for (name in gold.keys()) {
            val g = gold.getJSONObject(name)
            val (flows, table) = NetFlows.fromPackets(NetPackets.readPcap(cap(name)))
            assertEquals("$name packets", g.getInt("packets"), table.nPackets)
            assertEquals("$name arp", g.getInt("arp"), table.arp.size)
            val gf = g.getJSONArray("flows")
            assertEquals("$name flow count", gf.length(), flows.size)
            for (i in flows.indices) {
                val w = gf.getJSONObject(i); val f = flows[i]
                val head = "$name #$i ${f.src}:${f.sport}->${f.dst}:${f.dport}"
                if (w.getString("src") != f.src || w.getInt("sport") != f.sport || w.getString("dst") != f.dst ||
                    w.getInt("dport") != f.dport || w.getInt("proto") != f.proto) { bad.add("$head: tuple ${w}"); continue }
                if (w.getBoolean("attempt") != f.attempt || w.getBoolean("half_open") != f.halfOpen || w.getBoolean("answered") != f.answered)
                    bad.add("$head: attempt/half_open/answered")
                val wf = w.getJSONArray("features"); val kf = f.features()
                for (j in kf.indices) if (!close(wf.getDouble(j), kf[j])) { bad.add("$head: feature $j py=${wf.getDouble(j)} kt=${kf[j]}"); break }
                nFlows++
            }
        }
        if (bad.isNotEmpty()) fail("${bad.size} flow differences:\n" + bad.take(20).joinToString("\n"))
        assertTrue(nFlows > 1000)
    }

    @Test fun ruleSignalsMatchPython() {
        val bad = ArrayList<String>()
        for (name in gold.keys()) {
            val (flows, table) = NetFlows.fromPackets(NetPackets.readPcap(cap(name)))
            val got = bundle.rules.signals(flows, table.arp).map { listOf(it.id, it.severity, it.actor, it.target, it.count, it.fact) }
            val ws = gold.getJSONObject(name).getJSONArray("signals")
            val want = (0 until ws.length()).map { ws.getJSONObject(it).let { s ->
                listOf(s.getString("id"), s.getString("severity"), s.getString("actor"), s.getString("target"), s.getInt("count"), s.getString("fact")) } }
            if (got != want) bad.add("$name:\n  py=$want\n  kt=$got")
        }
        if (bad.isNotEmpty()) fail(bad.joinToString("\n"))
    }

    @Test fun flowModelMatchesPython() {
        var worst = 0.0; var bandDiff = 0; var n = 0
        for (name in gold.keys()) {
            val g = gold.getJSONObject(name)
            val (flows, _) = NetFlows.fromPackets(NetPackets.readPcap(cap(name)))
            val lg = g.getJSONArray("logits")
            for (i in flows.indices) {
                val want = lg.getJSONArray(i)
                val got = mlp.logits(FloatArray(46) { flows[i].features()[it].toFloat() })
                for (j in got.indices) worst = maxOf(worst, Math.abs(got[j] - want.getDouble(j)) / maxOf(1.0, Math.abs(want.getDouble(j))))
                val wl = FloatArray(want.length()) { want.getDouble(it).toFloat() }
                if (engine.score(wl).third != engine.score(got).third) bandDiff++
                n++
            }
        }
        assertTrue("max relative logit difference $worst", worst < 1e-4)
        assertEquals("flows whose band differs", 0, bandDiff)
        assertTrue(n > 1000)
    }

    @Test fun alertsAndVerdictsMatchPython() {
        val bad = ArrayList<String>()
        for (name in gold.keys()) {
            val g = gold.getJSONObject(name)
            val r = engine.analyze(cap(name))
            if (r.policy.verdict != g.getString("verdict")) bad.add("$name verdict py=${g.getString("verdict")} kt=${r.policy.verdict}")
            val wa = g.getJSONArray("alerts")
            val want = (0 until wa.length()).map { wa.getJSONObject(it) }.map { a ->
                listOf(a.getString("actor"), a.getString("verdict"), a.getString("headline"), a.getJSONArray("action_ids").toString(),
                    sigs(a.getJSONArray("signals")))
            }
            val got = r.alerts.map { a ->
                listOf(a.actor, a.policy.verdict, a.text.headline, JSONArray(a.text.actionIds).toString(),
                    a.signals.map { listOf(it.id, it.severity ?: it.band, it.fact) })
            }
            if (want != got) bad.add("$name alerts:\n  py=$want\n  kt=$got")
        }
        if (bad.isNotEmpty()) fail(bad.joinToString("\n"))
    }

    private fun sigs(a: JSONArray) = (0 until a.length()).map { a.getJSONObject(it) }.map { s ->
        listOf(s.getString("id"), if (s.isNull("severity")) s.getString("band") else s.getString("severity"), s.getString("fact"))
    }

    @Test fun failuresAndBadInput() {
        // a broken detector is never risk: nothing found + a failure -> INCONCLUSIVE; attacks still found by rules
        val e = NetEngine(bundle) { mlp }.apply { fail = setOf("flow_model") }
        assertEquals("INCONCLUSIVE", e.analyze(cap("benign_home")).policy.verdict)
        assertEquals("HIGH_RISK", e.analyze(cap("port_scan")).policy.verdict)
        val noModel = NetEngine(bundle) { null }
        assertEquals("INCONCLUSIVE", noModel.analyze(cap("benign_home")).policy.verdict)
        for (junk in listOf(ByteArray(0), ByteArray(100), "hello, this is not a capture at all".toByteArray()))
            assertEquals("UNSUPPORTED_INPUT", engine.analyze(junk).policy.verdict)
        // truncated capture: what was read is analysed, no crash
        val c = cap("port_scan")
        engine.analyze(c.copyOf(c.size / 2))
    }

    @Test fun demoCaptureFindsEveryAttack() {
        val r = engine.analyze(File(dir, "net_demo.pcap").readBytes())
        assertEquals("HIGH_RISK", r.policy.verdict)
        val ids = r.alerts.flatMap { a -> a.signals.map { it.id } }.toSet()
        for (id in listOf("net.port_scan", "net.brute_force", "net.dns_tunnel", "net.arp_spoof")) assertTrue("$id in $ids", id in ids)
    }
}
