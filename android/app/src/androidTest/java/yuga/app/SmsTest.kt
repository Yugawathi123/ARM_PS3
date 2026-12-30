package yuga.app

import android.Manifest
import android.content.pm.PackageManager
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import yuga.app.guard.AppId
import yuga.app.sms.FlagPolicy
import yuga.app.sms.Flagged
import yuga.app.sms.SmsCheck
import yuga.app.sms.SmsSetting

/**
 * The automatic SMS check on the phone with made-up messages and a made-up phone number. The flagged-domain entries these
 * tests add are for invented domains and expire after 30 days; the owner's History and Guard log are not cleared.
 */
@RunWith(AndroidJUnit4::class)
class SmsTest {
    private val inst = InstrumentationRegistry.getInstrumentation()
    private val app get() = inst.targetContext.applicationContext as YugaApp
    private val c get() = app.container

    private val number = "9000012345"
    private val scam = "Dear customer, your SBI KYC has expired and your account will be blocked today. Update now: " +
        "http://sbi-kyc-update-test.top/verify or call $number"
    private fun domains() = c.flagged.all().map { it.domain }

    @Test fun scamWithLinkWarnsAndRemembersOnlyTheDomain() {
        val w = SmsCheck.check(c, number, scam)
        assertNotNull(w); assertEquals("sbi-kyc-update-test.top", w!!.domain)
        assertEquals("90******45", w.sender)
        assertFalse("the number is in the warning", w.toString().contains(number))
        assertFalse("the message is in the warning", w.toString().contains("Dear customer"))
        assertTrue("sbi-kyc-update-test.top" in domains())
        assertFalse(c.flagged.all().toString().contains(number))
    }

    @Test fun scamWithoutLinkWarnsAndRemembersNothing() {
        val before = domains()
        val w = SmsCheck.check(c, "VM-TEST", "I am calling from your bank. Share the OTP sent to your phone now or your card will be blocked.")
        assertNotNull(w); assertNull(w!!.domain); assertEquals(before, domains())
    }

    @Test fun normalOtpAndMissedCallMessagesLeaveNothing() {
        val before = domains(); val history = c.history.list().size
        for (body in listOf("Mummy I will reach home by 7.", "Your OTP is 482910. Do not share it with anyone. -HDFC Bank",
                "You have a missed call from +91 $number on 30-12 at 10:15."))
            assertNull(body, SmsCheck.check(c, number, body))
        assertEquals(before, domains()); assertEquals(history, c.history.list().size)
    }

    @Test fun permissionDeniedKeepsTheSettingOffAndPasteStillWorks() {
        // Some phones refuse to revoke permissions from a test, so this runs only while the permission has not been granted.
        assumeTrue(app.checkSelfPermission(Manifest.permission.RECEIVE_SMS) != PackageManager.PERMISSION_GRANTED)
        SmsSetting.set(app, true)
        assertFalse(SmsSetting.on(app)); SmsSetting.set(app, false)
        assertTrue(FlagPolicy.isWarning(c.engine.analyze(scam, "paste").verdict))
    }

    @Test fun sharedAndVeryPopularSitesAreNotRemembered() {
        val policy = FlagPolicy(c.engine.norm)
        for (host in listOf("bit.ly", "docs.google.com", "google.com", "someone.github.io", "192.168.1.1"))
            assertNull(host, policy.flaggable(host))
        assertEquals("bad-site-test.top", policy.flaggable("login.bad-site-test.top"))
    }

    @Test fun guardWarnsOnceForAFlaggedDomainAndNotForOthers() {
        val now = System.currentTimeMillis()
        c.flagged.add(Flagged("match-test.top", "msg.credential_request_link", "a sample reason", "SUSPICIOUS", now))
        val e = threat.dns.DnsEvent(now, 10999, "Test app", "www.match-test.top")
        val id = AppId("test.app", "Test app")
        assertFalse("no match", c.guard.linkedToMessage(e, id, "other-test.top"))
        assertTrue(c.guard.linkedToMessage(e, id, "match-test.top"))
        assertFalse("second time", c.guard.linkedToMessage(e, id, "match-test.top"))
        val a = c.guard.store.alerts(true).first { it.domain == "${yuga.app.guard.GuardRuntime.LINKED_KEY}match-test.top" }
        val text = a.signals.joinToString { it.second }
        Log.i("YUGA_TEST", "linked alert: ${a.verdict} $text")
        assertTrue(text.contains("contacted")); assertFalse(text.contains("opened") || text.contains("hacked"))
        c.guard.store.dismiss(a.id)
    }

    @Test fun entriesExpireAfterThirtyDays() {
        val old = System.currentTimeMillis() - yuga.app.sms.FlaggedStore.RETENTION_MS - 1000
        c.flagged.add(Flagged("old-test.top", "x", "old", "SUSPICIOUS", old))
        assertNull(c.flagged.claim("old-test.top"))
        assertFalse("old-test.top" in domains())
    }

    /** The number sent in the messages is nowhere in the app's files or decrypted databases. */
    @Test fun theFakeNumberIsNotStoredAnywhere() {
        SmsCheck.check(c, number, scam)
        SmsCheck.check(c, number, "You have a missed call from +91 $number.")
        val dumped = c.flagged.all().toString() + c.history.list().toString() + c.guard.store.alerts(true).toString()
        assertFalse("in a database", dumped.contains(number))
        val dirs = listOfNotNull(app.filesDir, app.cacheDir, java.io.File(app.applicationInfo.dataDir, "shared_prefs"),
            app.getDatabasePath("x").parentFile)
        val hits = dirs.flatMap { it.walkTopDown().filter { f -> f.isFile && f.length() < 20_000_000 }.toList() }
            .filter { String(it.readBytes(), Charsets.ISO_8859_1).contains(number) }
        Log.i("YUGA_TEST", "number search: ${dirs.size} folders, files containing it: ${hits.map { it.name }}")
        assertEquals(emptyList<java.io.File>(), hits)
    }
}
