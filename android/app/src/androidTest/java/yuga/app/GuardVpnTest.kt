package yuga.app

import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import yuga.app.guard.DnsVpnService

/**
 * The DNS Guard end to end on a phone or emulator: the VPN comes up, other apps' internet still works through it,
 * the debug test name raises a HIGH_RISK alert attributed to the app that looked it up, blocking a domain answers
 * NXDOMAIN, and the Guard stops cleanly. Lookups are made by the shell user (uid 2000), which goes through the tunnel
 * (Expose itself is excluded from it).
 * Needs the VPN consent once; without a person to tap it: adb shell appops set in.yuga.threatassistant ACTIVATE_VPN allow
 * Run: gradlew :app:connectedDebugAndroidTest -Pandroid.testInstrumentationRunnerArguments.class=yuga.app.GuardVpnTest
 */
@RunWith(AndroidJUnit4::class)
class GuardVpnTest {
    private val inst = InstrumentationRegistry.getInstrumentation()
    private val ctx = inst.targetContext
    private val rt get() = (ctx.applicationContext as YugaApp).container.guard

    private fun sh(cmd: String): String = inst.uiAutomation.executeShellCommand(cmd).let { pfd ->
        ParcelFileDescriptor.AutoCloseInputStream(pfd).use { String(it.readBytes()) }
    }.also { Log.i("YUGA_TEST", "$ $cmd\n$it") }

    private fun waitFor(ms: Long, what: String, cond: () -> Boolean) {
        val end = System.currentTimeMillis() + ms
        while (System.currentTimeMillis() < end) { if (cond()) return; Thread.sleep(250) }
        throw AssertionError("timed out waiting for $what")
    }

    @After fun stop() {
        runCatching { rt.store.unblock("blocked-by-test.example") }
        DnsVpnService.stop(ctx)
    }

    @Test fun guardEndToEnd() {
        assumeTrue("VPN consent missing: adb shell appops set ${ctx.packageName} ACTIVATE_VPN allow", VpnService.prepare(ctx) == null)
        val start = System.currentTimeMillis()        // the user's log is not cleared: only alerts from this run are judged
        fun fresh() = rt.store.alerts(true).filter { it.lastMs >= start }
        DnsVpnService.start(ctx)
        waitFor(60_000, "Guard running") { rt.state.value.running }
        waitFor(30_000, "tun interface") { Regex("""\btun\d+:""").containsMatchIn(sh("ip link")) }
        Thread.sleep(2000)

        // 1. internet still works for other apps (name resolution goes through the Guard)
        val ok = sh("ping -c 1 -W 5 www.google.com")
        assertTrue("lookup through the Guard failed: $ok", ok.contains("PING www.google.com ("))

        // 2. the debug test name raises a HIGH_RISK alert, attributed to the shell (uid 2000)
        sh("ping -c 1 -W 5 guard-test.yuga.invalid")
        waitFor(30_000, "alert for guard-test.yuga.invalid") { fresh().any { it.qname == "guard-test.yuga.invalid" } }
        val a = fresh().first { it.qname == "guard-test.yuga.invalid" }
        Log.i("YUGA_TEST", "alert: ${a.verdict} app=${a.app} label=${a.label} uid=${a.uid} headline=${a.headline}")
        assertEquals("HIGH_RISK", a.verdict)
        if (android.os.Build.VERSION.SDK_INT >= 29) assertEquals("lookup attributed to the shell", 2000, a.uid)

        // 3. a blocked domain gets no address (NXDOMAIN from the Guard)
        rt.store.block("blocked-by-test.example"); rt.refreshBlocked(); Thread.sleep(500)
        val b = sh("ping -c 1 -W 5 www.blocked-by-test.example")
        assertTrue("blocked domain resolved: $b", !b.contains("PING www.blocked-by-test.example ("))

        // 4. lookups were counted, and the log keeps names only (domains, no addresses or content)
        waitFor(15_000, "lookup counts flushed") { rt.store.appsToday().isNotEmpty() }
        Log.i("YUGA_TEST", "apps today: ${rt.store.appsToday()}; state ${rt.state.value}")
        for (al in fresh()) Log.i("YUGA_TEST", "alert ${al.label} ${al.domain} ${al.verdict} ${al.signals.map { it.first }}")
        // no app other than the shell (which looked up the test name) gets an alert; network problems are "This network"
        assertTrue(fresh().all { it.app == "uid:2000" || it.app == "network" })

        // 5. clean stop: the tunnel goes away and internet still works without it
        DnsVpnService.stop(ctx)
        waitFor(30_000, "Guard stopped") { !rt.state.value.running }
        waitFor(30_000, "tun removed") { !Regex("""\btun\d+:""").containsMatchIn(sh("ip link")) }
        assertTrue(sh("ping -c 1 -W 5 www.google.com").contains("PING www.google.com ("))
    }
}
