package threat

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import yuga.app.guard.GuardPhase
import yuga.app.guard.UsageRule
import yuga.app.guard.displayLabel

/** All byte series here are SYNTHETIC: there is no recorded or labelled usage data. */
class GuardLogicTest {
    private fun mb(n: Int) = n * 1024L * 1024
    private val steady = listOf(40, 35, 50, 45, 38, 42, 47).map(::mb)

    @Test fun bigJumpAfterSevenDaysIsUnusual() = assertTrue(UsageRule.isUnusual(mb(600), steady, 7))

    @Test fun noAlertWhileLearning() {
        assertFalse(UsageRule.isUnusual(mb(600), steady, 6))
        assertFalse(UsageRule.isUnusual(mb(600), steady.take(6), 9))
    }

    @Test fun ordinaryDaysAreQuiet() {
        for (today in listOf(10, 49, 60, 100)) assertFalse(UsageRule.isUnusual(mb(today), steady, 30))
        // an app whose days swing widely is not flagged for one of its usual big days
        val swinging = listOf(5, 300, 10, 250, 20, 280, 200).map(::mb)
        assertFalse(UsageRule.isUnusual(mb(400), swinging, 30))
    }

    @Test fun silentAppSuddenlyUsingDataIsUnusual() {
        assertTrue(UsageRule.isUnusual(mb(80), List(7) { 0L }, 8))
        assertFalse(UsageRule.isUnusual(mb(20), List(7) { 0L }, 8))
    }

    @Test fun phases() {
        assertEquals(GuardPhase.PAUSED, GuardPhase.of(false, null, null))
        assertEquals(GuardPhase.PAUSED, GuardPhase.of(true, "dns.google", null))
        assertEquals(GuardPhase.LEARNING, GuardPhase.of(true, null, 3))
        assertEquals(GuardPhase.PROTECTING, GuardPhase.of(true, null, 7))
        assertEquals(GuardPhase.PROTECTING, GuardPhase.of(true, null, null))
    }

    @Test fun numberedLabelsBecomeUnknownApp() {
        assertEquals("Unknown app", displayLabel("App 10209"))
        assertEquals("App Store", displayLabel("App Store"))
    }
}

class GuardAppNamesTest {
    private val store = HashMap<String, Int>()
    private val names = yuga.app.guard.UnknownNames({ store[it] ?: 0 }, { store.size }, { k, n -> store[k] = n })

    @Test fun differentUnknownAppsGetStableNumbers() {
        assertEquals("Unknown app 1", names.label("uid:10209", "App 10209"))
        assertEquals("Unknown app 2", names.label("uid:10310", "Unknown app"))
        assertEquals("Unknown app 1", names.label("uid:10209", "Unknown app 1"))
        assertEquals("Unknown app", names.label("unknown", "Unknown app"))
        assertEquals("WhatsApp", names.label("com.whatsapp", "WhatsApp"))
    }

    @Test fun sameNameIsOneRow() {
        val rows = listOf(
            yuga.app.guard.LookupRow("uid:1000", "Android system", "ntp.org", 2),
            yuga.app.guard.LookupRow("uid:1051", "Android system", "ntp.org", 1),
            yuga.app.guard.LookupRow("uid:1051", "Android system", "android.com", 1),
            yuga.app.guard.LookupRow("uid:10209", "Unknown app 1", "a.com", 9))
        val out = yuga.app.guard.mergeApps(rows, mapOf("uid:1051" to 1))
        assertEquals(listOf("Unknown app 1", "Android system"), out.map { it.label })
        assertEquals(4, out[1].lookups); assertEquals(2, out[1].domains); assertEquals(1, out[1].alerts)
        assertEquals(listOf("uid:1000", "uid:1051"), out[1].keys)
    }
}

class GuardTextTest {
    private val now = java.util.Calendar.getInstance().apply { set(2026, 11, 26, 15, 0, 0) }.timeInMillis
    private fun alert(id: Long, verdict: String, agoMs: Long) = yuga.app.guard.GuardAlert(id, "a$id", "App $id", null, "d.example",
        "d.example", verdict, "r", emptyList(), emptyList(), "h", emptyList(), "template", now - agoMs, now - agoMs, 1, "{}")

    @Test fun todayIsHighRiskFirstAndOlderDaysAreEarlier() {
        val all = listOf(alert(1, "SUSPICIOUS", 1_000), alert(2, "HIGH_RISK", 3_600_000), alert(3, "HIGH_RISK", 2 * 86_400_000L),
            alert(4, "SUSPICIOUS", 500))
        assertEquals(listOf(2L, 4L, 1L), yuga.app.ui.GuardText.today(all, now).map { it.id })
        assertEquals(listOf(3L), yuga.app.ui.GuardText.earlier(all, now).map { it.id })
    }

    @Test fun protectedOnlyWhenTheGuardWorks() {
        val t = yuga.app.ui.GuardText
        assertEquals("You're protected. No dangerous sites found today.", t.status(true, false, false, 0))
        assertEquals("2 warnings today. Tap to see them.", t.status(true, false, false, 2))
        assertEquals("1 warning today. Tap to see it.", t.status(true, false, false, 1))
        assertEquals("Guard is off. Turn it on to get warnings.", t.status(false, false, false, 2))
        for (s in listOf(t.status(false, false, false, 0), t.status(false, true, false, 0), t.status(true, false, true, 0)))
            assert(!s.contains("protected"))
        assertEquals("1 site checked", t.sites(1)); assertEquals("44 sites checked", t.sites(44))
    }

    @Test fun reasonNamesTheStrongestSign() {
        val t = yuga.app.ui.GuardText
        assertEquals("On a list of known dangerous sites", t.reason(listOf("dns.new_for_app", "dns.known_bad"), false))
        assertEquals("Looks like a fake copy of a known brand", t.reason(listOf("dns.brand_lookalike"), false))
        assertEquals("Used much more data than usual", t.reason(emptyList(), true))
    }

    @Test fun adbShellIsToldToTurnOffDebuggingNotToUninstall() {
        val t = yuga.app.ui.GuardText
        val text = { id: String -> if (id == "block_domain") "Block it." else "uninstall it" }
        assertEquals(listOf("Block it.", "Turn off USB and wireless debugging if you are not using it."),
            t.actions(listOf("block_domain", "app_settings", "keep_guard_on"), true, text))
        assertEquals(listOf("Block it.", "uninstall it"), t.actions(listOf("block_domain", "app_settings"), false, text))
    }

    @Test fun aFailedLlamaIsSaidPlainly() {
        val t = yuga.app.ui.GuardText
        for (s in listOf("rejected_ungrounded", "timeout", "error", "unavailable")) {
            assert(t.llamaFailed(s)); assert(t.author(s).contains("fixed template")) }
        assert(!t.llamaFailed("validated")); assert(!t.llamaFailed("template"))
    }
}
