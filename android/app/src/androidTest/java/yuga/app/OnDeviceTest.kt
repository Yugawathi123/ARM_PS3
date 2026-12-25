package yuga.app

import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import threat.v2.llm.ExplainV2

/**
 * Phone-only checks (run: gradlew :app:connectedDebugAndroidTest, with the phone on USB debugging).
 * The JVM tests already prove Kotlin = Python for everything except the ExecuTorch runtime itself; these close the gap.
 * Results go to logcat with tag YUGA_TEST (and the Gradle report). Nothing here is a benchmark: Phase 7 measures.
 */
@RunWith(AndroidJUnit4::class)
class OnDeviceTest {
    private val ctx = InstrumentationRegistry.getInstrumentation().targetContext
    private val testCtx = InstrumentationRegistry.getInstrumentation().context
    private val app get() = ctx.applicationContext as YugaApp
    private fun testAsset(n: String) = testCtx.assets.open(n).use { String(it.readBytes(), Charsets.UTF_8) }

    /** The .pte on the phone (XNNPACK, arm64) gives the same logits/attributions as PyTorch on the PC. */
    @Test fun pteMatchesPython() {
        for (model in listOf("message_v2", "url_v2", "dga_v1")) {
            val g = JSONObject(testAsset("${model}_goldens.json"))
            val pte = app.container.modelFile("$model.pte")
            val scorer = PteScorer(pte.absolutePath)
            val cases = g.getJSONArray("cases")
            var maxLogit = 0.0
            var maxAttr = 0.0
            for (i in 0 until cases.length()) {
                val c = cases.getJSONObject(i)
                val ids = c.getJSONArray("ids").let { a -> LongArray(a.length()) { a.getLong(it) } }
                val r = scorer.run(ids, "")
                maxLogit = maxOf(maxLogit, Math.abs(r.logit - c.getDouble("logit")))
                val a = c.getJSONArray("attr")
                for (k in 0 until a.length()) maxAttr = maxOf(maxAttr, Math.abs(r.attr[k] - a.getDouble(k)))
            }
            Log.i("YUGA_TEST", "$model: ${cases.length()} cases, max |logit diff| $maxLogit, max |attr diff| $maxAttr")
            assertTrue("$model logit diff $maxLogit", maxLogit < 1e-3)
            assertTrue("$model attribution diff $maxAttr", maxAttr < 1e-3)
        }
    }

    /** DNS Guard detection on the phone: the debug test name, a DGA name (real .pte) and a look-alike alert; a plain name is silent. */
    @Test fun guardDetectsOnPhone() {
        val g = app.container.guard.newGuard()
        fun ev(q: String, app: String = "Test app") = threat.dns.DnsEvent(System.currentTimeMillis(), 10999, app, q)
        assertEquals("HIGH_RISK", g.process(ev("guard-test.yuga.invalid")).verdict)
        assertEquals("SAFE_UNVERIFIED", g.process(ev("www.google.com")).verdict)
        assertEquals("SUSPICIOUS", g.process(ev("hdfcbank-kyc-update.com")).verdict)
        val d = g.process(ev("xkq7v2lmz9p.top"))
        Log.i("YUGA_TEST", "guard dga: ${d.verdict} ${d.signals.map { it.id to it.score }}")
        assertEquals("HIGH_RISK", d.verdict)
        val sims = app.container.guard.simulate()
        Log.i("YUGA_TEST", "simulation: ${sims.map { it.app to it.result.qname }}")
        assertEquals(5, sims.size)
    }

    /** Network checker: flow_v1.pte on the phone gives PyTorch's logits, and the demo capture finds every attack. */
    @Test fun networkModelAndDemoOnPhone() {
        val g = JSONObject(testAsset("flow_v1_goldens.json"))
        val c = app.container
        c.netEngine                                                     // copies flow_v1.pte out of the APK
        val pte = java.io.File(ctx.filesDir, "models").listFiles()?.firstOrNull { it.name.startsWith("flow_v1-") }
            ?: run { c.netEngine.analyze(c.demoCapture()); java.io.File(ctx.filesDir, "models").listFiles()!!.first { it.name.startsWith("flow_v1-") } }
        val s = PteFlowScorer(pte.absolutePath)
        val rows = g.getJSONArray("rows"); val lg = g.getJSONArray("logits")
        var worst = 0.0
        for (i in 0 until rows.length()) {
            val r = rows.getJSONArray(i); val w = lg.getJSONArray(i)
            val got = s.logits(FloatArray(r.length()) { r.getDouble(it).toFloat() })
            for (j in got.indices) worst = maxOf(worst, Math.abs(got[j] - w.getDouble(j)) / maxOf(1.0, Math.abs(w.getDouble(j))))
        }
        val t0 = System.nanoTime()
        val rep = c.netEngine.analyze(c.demoCapture())
        val ms = (System.nanoTime() - t0) / 1e6
        Log.i("YUGA_TEST", "flow_v1.pte: ${rows.length()} rows, max rel logit diff $worst; demo capture ${rep.policy.verdict}, " +
            "${rep.flows} flows, ${rep.alerts.size} alerts, $ms ms")
        assertTrue("flow_v1 rel diff $worst", worst < 1e-3)
        assertEquals("HIGH_RISK", rep.policy.verdict)
        assertTrue(rep.detectors.all { it.ok })
    }

    /** The whole engine on the phone (real .pte models) gives the Python verdict on every golden case. */
    @Test fun engineVerdictsMatchPython() {
        val g = JSONObject(testAsset("engine_v2_goldens.json")).getJSONArray("cases")
        val e = app.container.engine
        var same = 0
        val diffs = ArrayList<String>()
        for (i in 0 until g.length()) {
            val c = g.getJSONObject(i)
            val fails = c.getJSONArray("fail").let { f -> (0 until f.length()).map { f.getString(it) }.toSet() }
            val want = c.getJSONObject("expect").getJSONObject("policy").getString("verdict")
            val got = e.analyze(c.getString("input"), "test", fails).verdict
            if (got == want) same++ else diffs.add("${c.getString("id")}: python $want, phone $got")
        }
        Log.i("YUGA_TEST", "engine on phone: $same/${g.length()} verdicts identical; ${diffs.take(20)}")
        assertEquals(diffs.joinToString("\n"), g.length(), same)
    }

    /** Regression (Phase 7 crash): a check after Llama has loaded must still work (Llama's load resets ExecuTorch's
     *  shared thread pool; the char-CNNs are reloaded after it). Skipped when Llama is not installed. */
    @Test fun checksStillWorkAfterLlamaLoads() = runBlocking<Unit> {
        val c = app.container
        val before = c.engine.analyze("Your SBI KYC is pending, update now at http://sbi-kyc-update.top/login").verdict
        val llm = c.llm()
        assumeTrue("Llama not installed", llm != null)
        llm!!.explain(ExplainV2.evidenceFromJson(JSONObject(testAsset("llm_fixtures.json")).getJSONArray("prompt_cases")
            .let { a -> (0 until a.length()).map { a.getJSONObject(it) }.first { it.getBoolean("llm_applicable") } }.getJSONObject("ev")))
        val after = c.engine.analyze("Your SBI KYC is pending, update now at http://sbi-kyc-update.top/login").verdict
        Log.i("YUGA_TEST", "check after Llama load: $before -> $after")
        assertEquals(before, after)
    }

    /** A user can explain, check something else, then explain again in one app run: Llama must still generate after
     *  the char-CNNs have been reloaded and run. */
    @Test fun llamaStillGeneratesAfterAnotherCheck() = runBlocking<Unit> {
        val c = app.container
        val llm = c.llm()
        assumeTrue("Llama not installed", llm != null)
        val ev = ExplainV2.evidenceFromJson(JSONObject(testAsset("llm_fixtures.json")).getJSONArray("prompt_cases")
            .let { a -> (0 until a.length()).map { a.getJSONObject(it) }.first { it.getBoolean("llm_applicable") } }.getJSONObject("ev"))
        val link = "Your SBI KYC is pending, update now at http://sbi-kyc-update.top/login"
        c.engine.analyze(link)
        repeat(3) { i ->
            val r = llm!!.explain(ev)
            Log.i("YUGA_TEST", "llama after check, round $i: ${r.status} in ${r.elapsedMs} ms")
            assertTrue("round $i: ${r.error}", r.status != "error")
            c.engine.analyze(link)
        }
    }

    /** History is encrypted at rest and stores only masked text. */
    @Test fun historyIsEncryptedAndMasked() {
        val c = app.container
        val ev = c.engine.analyze("Your OTP is 482910. Share it with our agent to stop the block. A/c 123456781234")
        val id = c.history.save(ev, ev.template, "template")
        val item = c.history.list().first { it.id == id }
        assertFalse(item.maskedText.contains("482910"))
        assertFalse(item.maskedText.contains("12345678"))
        val raw = ctx.getDatabasePath("history.db").readBytes()
        assertFalse("database file has a plain SQLite header", String(raw, 0, 16, Charsets.ISO_8859_1).startsWith("SQLite format 3"))
        c.history.delete(id)
    }

    /** Llama on the phone: loads, explains warnings within the deadline, and the validator decides. Skipped (not
     *  failed) when the model has not been pushed. Logs load time and per-explanation time for the report. */
    @Test fun llamaExplainsOnDevice() = runBlocking {
        val c = app.container
        val llm = c.llm()
        assumeTrue("Llama not installed in ${c.llamaDir}", llm != null)
        val fx = JSONObject(testAsset("llm_fixtures.json")).getJSONArray("prompt_cases")
        val evs = (0 until fx.length()).map { fx.getJSONObject(it) }.filter { it.getBoolean("llm_applicable") }.take(5)
        val statuses = HashMap<String, Int>()
        for (o in evs) {
            val r = llm!!.explain(ExplainV2.evidenceFromJson(o.getJSONObject("ev")))
            statuses.merge(r.status, 1, Int::plus)
            Log.i("YUGA_TEST", "llama ${o.getString("id")}: ${r.status} in ${r.elapsedMs} ms (load ${llm.lastLoadMs} ms): ${r.completion}")
        }
        Log.i("YUGA_TEST", "llama statuses $statuses")
        assertTrue("Llama never produced an answer: $statuses", statuses.keys.any { it != "error" })
    }

    /** The test-domain alert must be explained by Llama itself (validator passed), not by the template. */
    @Test fun llamaExplainsGuardAlert() = runBlocking<Unit> {
        val c = app.container
        val llm = c.llm()
        assumeTrue("Llama not installed in ${c.llamaDir}", llm != null)
        val r = c.guard.newGuard().process(threat.dns.DnsEvent(System.currentTimeMillis(), 2000, "ADB shell", "guard-test.yuga.invalid"))
        assertEquals("HIGH_RISK", r.verdict)
        val e = llm!!.explain(r.llmEvidence(), with = c.explainDns)
        Log.i("YUGA_TEST", "llama guard alert: ${e.status} in ${e.elapsedMs} ms: ${e.completion}")
        assertEquals("validated", e.status)
    }
}
