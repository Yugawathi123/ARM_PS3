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
