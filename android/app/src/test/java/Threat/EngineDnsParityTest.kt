package threat

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Test
import threat.dns.DnsEvent
import threat.dns.DnsGuard
import threat.dns.DnsGuardConfig
import threat.v2.Bloom
import threat.v2.EngineAssets
import threat.v2.llm.ExplainV2
import threat.v2.llm.Explanation
import threat.v2.llm.Reason
import java.io.File

/**
 * DNS Guard parity: threat/dns/DnsGuard.kt against core/network/dns_guard.py on every golden case
 * (tests/run_dns_golden.py -> artifacts/android/dns_goldens.json), event by event: verdict, rule, signals and facts,
 * detector statuses, template headline and actions. DGA scores are replayed from Python (ExecuTorch only runs on the
 * phone; the .pte itself is checked by OnDeviceTest and its encoder by CharEncoderParityTest). Also the DNS Llama
 * prompt and validator (ml/llm/export_llm_assets.py -> llm_fixtures_dns.json).
 */
class EngineDnsParityTest {
    private val dir = File("../android-assets")
    private fun txt(n: String) = File(dir, n).readText(Charsets.UTF_8)
    private val assets = EngineAssets(txt("engine_v2.json"), txt("psl_v2.txt"), txt("allowlist_v2.txt"),
        txt("confusables_v2.tsv"), txt("scripts_v2.tsv"), Bloom(File(dir, "feed.bloom").readBytes()))
    private val explain = ExplainV2(txt("llm_config_dns.json"))
    private val cfg = DnsGuardConfig(txt("dns_guard.json"))
    private val g = JSONObject(txt("dns_goldens.json"))
    private fun JSONArray.strs() = (0 until length()).map { getString(it) }

    @Test fun everyGoldenEventMatchesPython() {
        val probs = g.getJSONObject("dga_probs")
        val th = g.getJSONObject("dga_thresholds")
        val cases = g.getJSONArray("cases")
        var events = 0
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            val id = c.getString("id")
            val guard = DnsGuard(cfg, assets, explain, txt("llm_config_dns.json"),
                { d -> probs.getDouble(d) }, th.getDouble("flag"), th.getDouble("high"), g.getJSONArray("test_domains").strs())
            val fail = c.getJSONArray("fail").strs().toSet()
            val evs = c.getJSONArray("events"); val steps = c.getJSONArray("steps")
            for (k in 0 until evs.length()) {
                val r = guard.process(DnsEvent.fromJson(evs.getJSONObject(k)), fail)
                val w = steps.getJSONObject(k)
                val at = "$id #$k"
                assertEquals(at, w.getString("verdict"), r.verdict)
                assertEquals(at, w.getString("rule_id"), r.ruleId)
                val ws = w.getJSONArray("signals").let { a -> (0 until a.length()).map { a.getJSONArray(it).let { s -> listOf(s.getString(0), s.optString(1), s.getString(2)) } } }
                assertEquals(at, ws, r.signals.map { listOf(it.id, it.level, it.fact) })
                val wd = w.getJSONArray("detectors").let { a -> (0 until a.length()).map { a.getJSONArray(it).let { s -> s.getString(0) to s.getString(1) } } }
                assertEquals(at, wd, r.detectors.map { it.id to it.status })
                assertEquals(at, w.getString("headline"), r.template.headline)
                assertEquals(at, w.getJSONArray("actions").strs(), r.template.actionIds)
                assertEquals(at, w.getBoolean("show"), r.show)
                if (!w.isNull("dga_score")) assertEquals(at, w.getDouble("dga_score"), r.signals.first { it.id == "ml.dga" }.score!!, 1e-9)
                events++
            }
        }
        assert(cases.length() >= 100 && events > 300) { "too few cases/events: ${cases.length()} / $events" }
    }

    @Test fun reservedAddressesMatchNetRules() {
        val guard = DnsGuard(cfg, assets, explain, txt("llm_config_dns.json"), null, 0.5, 0.9)
        for (ip in listOf("192.168.0.1", "10.1.2.3", "172.16.0.1", "100.64.0.1", "127.0.0.1", "169.254.1.1", "::1", "fe80::1", "fd00::1"))
            assert(guard.isReserved(ip)) { ip }
        for (ip in listOf("8.8.8.8", "142.250.183.14", "2404:6800:4007:81a::200e", "not-an-ip"))
            assert(!guard.isReserved(ip)) { ip }
    }

    private fun expl(o: JSONObject) = Explanation(o.getString("headline"),
        o.getJSONArray("reasons").let { a -> (0 until a.length()).map { a.getJSONObject(it) }.map { Reason(it.getString("signal_id"), it.getString("text")) } },
        o.getJSONArray("action_ids").strs())

    @Test fun dnsLlamaPromptsAndValidatorMatchPython() {
        val fx = JSONObject(txt("llm_fixtures_dns.json"))
        assertEquals(fx.getString("static_prefix"), explain.staticPrefix)
        val pc = fx.getJSONArray("prompt_cases")
        for (i in 0 until pc.length()) {
            val c = pc.getJSONObject(i)
            val ev = ExplainV2.evidenceFromJson(c.getJSONObject("ev"))
            assertEquals(c.getString("id"), c.getString("user_prompt"), explain.userPrompt(ev))
            assertEquals(c.getString("id"), c.getString("chat_prompt"), explain.chatPrompt(ev))
            assertEquals(c.getString("id"), c.getString("headline_start"), explain.headlineStart(ev))
            assertEquals(c.getString("id"), c.getJSONObject("template").getString("headline"), explain.template(ev).headline)
        }
        val vc = fx.getJSONArray("validator_cases")
        val st = HashMap<String, Int>()
        for (i in 0 until vc.length()) {
            val c = vc.getJSONObject(i)
            val ev = ExplainV2.evidenceFromJson(c.getJSONObject("ev"))
            val v = explain.validate(c.getString("completion"), ev, on = c.getBoolean("llm_reasons"))
            assertEquals(c.getString("name"), c.getString("status"), v.status)
            if (v.status == "validated") assertEquals(c.getString("name"), expl(c.getJSONObject("text")), v.text)
            st.merge(v.status, 1, Int::plus)
        }
        for (s in listOf("validated", "rejected_json", "rejected_length", "rejected_ids", "rejected_entities", "rejected_ungrounded", "rejected_wording"))
            assert((st[s] ?: 0) > 0) { "no DNS fixture for $s: $st" }
    }
}
