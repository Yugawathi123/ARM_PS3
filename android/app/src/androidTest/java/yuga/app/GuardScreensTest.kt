package yuga.app

import android.graphics.Bitmap
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.dp
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TestRule
import org.junit.runner.RunWith
import org.junit.runners.model.Statement
import yuga.app.guard.AppDay
import yuga.app.guard.GuardAlert
import yuga.app.guard.GuardState
import yuga.app.ui.GuardAboutScreen
import yuga.app.ui.GuardAlertScreen
import yuga.app.ui.GuardActions
import yuga.app.ui.GuardHome
import yuga.app.ui.GuardSettings
import yuga.app.ui.GuardWarningsScreen
import yuga.app.ui.SettingsActions
import yuga.app.ui.SettingsScreen
import yuga.app.ui.SettingsState
import yuga.app.ui.ThemeMode
import yuga.app.ui.YugaTheme

/** The Network tab with SAMPLE data (no stored data is read or changed). Saves a picture of each state. */
@RunWith(AndroidJUnit4::class)
class GuardScreensTest {
    @get:Rule(order = 0) val retry = TestRule { base, _ ->
        object : Statement() {
            override fun evaluate() {
                var last: Throwable? = null
                repeat(3) { try { base.evaluate(); return } catch (e: IllegalStateException) {
                    if (e.message?.contains("No compose hierarchies") != true) throw e; last = e } }
                throw last!!
            }
        }
    }
    @get:Rule(order = 1) val rule = createComposeRule()

    private val now = System.currentTimeMillis()
    private fun alert(id: Long, label: String, verdict: String, signal: String, ago: Long) = GuardAlert(id, "p$id", label, null,
        "sample.example", "sample.example", verdict, "r", listOf(signal to "fact"), emptyList(), "headline", emptyList(),
        "template", now - ago, now - ago, 1, "{}")
    private val warnings = listOf(
        alert(1, "Chrome", "HIGH_RISK", "dns.known_bad", 0), alert(2, "WhatsApp", "SUSPICIOUS", "dns.brand_lookalike", 1),
        alert(3, "Flashlight", "HIGH_RISK", "ml.dga", 2), alert(4, "Browser", "SUSPICIOUS", "dns.hijack", 3),
        alert(5, "Old app", "SUSPICIOUS", "dns.open_wifi", 3 * 86_400_000L))
    private val apps = listOf(AppDay("a", "Chrome", 40, 21, 1), AppDay("b", "WhatsApp", 30, 12, 1), AppDay("c", "Meesho", 20, 8, 0),
        AppDay("d", "Fourth app", 10, 3, 0))
    private val on = GuardState(running = true, startedMs = now)
    private var tappedWarnings = 0
    private val actions = GuardActions({}, {}, {}, {}, { tappedWarnings++ }, {}, {})

    private fun show(fontScale: Float? = null, content: @Composable () -> Unit) = rule.setContent {
        YugaTheme(false, ThemeMode.System, reduceMotion = true) {
            val d = LocalDensity.current
            CompositionLocalProvider(LocalDensity provides Density(d.density, fontScale ?: d.fontScale)) {
                Surface(color = MaterialTheme.colorScheme.background) { content() }
            }
        }
    }

    private fun home(state: GuardState, w: List<GuardAlert>, fontScale: Float? = null) =
        show(fontScale) { GuardHome(state, false, w, apps, 44, 9, null, emptyList(), actions, now) }

    private fun shot(name: String) {
        val dir = InstrumentationRegistry.getInstrumentation().targetContext.getExternalFilesDir("shots")!!
        java.io.File(dir, "$name.png").outputStream().use { rule.onRoot().captureToImage().asAndroidBitmap().compress(Bitmap.CompressFormat.PNG, 100, it) }
    }

    private fun smallTargets(): List<String> = rule.onAllNodes(SemanticsMatcher.keyIsDefined(SemanticsActions.OnClick)).fetchSemanticsNodes()
        .mapNotNull { n ->
            val w = with(rule.density) { n.size.width.toDp() }; val h = with(rule.density) { n.size.height.toDp() }
            val label = listOfNotNull(n.config.getOrNull(SemanticsProperties.ContentDescription)?.joinToString(),
                n.config.getOrNull(SemanticsProperties.Text)?.joinToString { it.text }).joinToString(" ")
            if (w < 47.5.dp || h < 47.5.dp || label.isBlank()) "${w}x$h '$label'" else null
        }

    private fun text(t: String) = rule.onAllNodesWithText(t, substring = true).fetchSemanticsNodes().size

    @Test fun guardOff() {
        home(GuardState(), emptyList())
        rule.onNodeWithText("Guard is off. Turn it on to get warnings.").assertIsDisplayed()
        assertEquals(0, text("protected")); assertEquals(0, text("44 sites checked"))
        assertEquals(emptyList<String>(), smallTargets()); shot("1_guard_off")
    }

    @Test fun onWithNoWarnings() {
        home(on, emptyList())
        rule.onNodeWithText("You're protected. No dangerous sites found today.").assertIsDisplayed()
        rule.onNodeWithText("44 sites checked").assertIsDisplayed()
        rule.onNodeWithText("No warnings today.").assertIsDisplayed()
        assertEquals(0, text("Fourth app")); assertEquals(0, text("lookup")); assertEquals(0, text("DNS"))
        assertEquals(emptyList<String>(), smallTargets()); shot("2_on_no_warnings")
    }

    @Test fun onWithWarnings() {
        home(on, warnings)
        rule.onNodeWithText("4 warnings today. Tap to see them.").performClick()
        assertEquals(1, tappedWarnings)
        assertEquals(1, text("On a list of known dangerous sites"))
        assertEquals("only 3 on the main page", 0, text("This network may be sending you"))
        assertEquals(0, text("Old app"))
        assertEquals(emptyList<String>(), smallTargets()); shot("3_on_with_warnings")
    }

    @Test fun privateDnsNeverSaysProtected() {
        home(on.copy(privateDns = "dns.example"), emptyList())
        rule.onNodeWithText("Guard is paused. It can't check sites right now.").assertIsDisplayed()
        assertEquals(0, text("protected")); shot("4_paused")
    }

    @Test fun veryLargeTextStillReachesEverything() {
        home(on, warnings, fontScale = 2f)
        assertEquals(emptyList<String>(), smallTargets()); shot("5_large_text_top")
        rule.onNodeWithText("How Guard works and its limits").performScrollTo().assertIsDisplayed()
        shot("6_large_text_bottom")
    }

    @Test fun allWarningsPage() {
        show { GuardWarningsScreen(warnings, {}, {}, now) }
        rule.onNodeWithText("Earlier").assertExists(); assertEquals(1, text("Old app"))
        assertEquals(emptyList<String>(), smallTargets()); shot("7_all_warnings")
    }

    @Test fun limitsPageKeepsEveryLimit() {
        show { GuardAboutScreen(null, {}) }
        for (t in listOf("never sees pages, messages or passwords", "no certificates", "miss new threats", "does not guarantee",
            "alone gives no warning", "own encrypted DNS", "Private DNS server", "Unknown app", "keeps it encrypted", "deleted after 30 days",
            "Nothing is uploaded", "one notification per app per hour")) assertTrue(t, text(t) > 0)
        assertEquals(emptyList<String>(), smallTargets()); shot("8_how_it_works")
    }

    @Test fun settingsAsksBeforeClearing() {
        var cleared = 0
        show { SettingsScreen(SettingsState(ThemeMode.System, false, 1f, true, true, "status", listOf("v"), null),
            SettingsActions({}, {}, {}, {}, {}, {}), GuardSettings(clearLog = { cleared++ })) }
        rule.onNodeWithText("Clear the Guard log").performScrollTo().performClick()
        assertEquals(0, cleared)
        rule.onNodeWithText("Keep").performClick(); assertEquals(0, cleared)
        rule.onNodeWithText("Clear the Guard log").performClick(); rule.onNodeWithText("Clear").performClick(); assertEquals(1, cleared)
        rule.onNodeWithText("Try a simulation").performScrollTo(); shot("9_settings_demo_tools")
        rule.onNodeWithText("Analyse a capture file").performScrollTo().assertIsDisplayed()
    }

    private val words = mapOf("block_domain" to "Block this domain in Expose's Network Guard, so no app on this phone can reach it.",
        "app_settings" to "Open the app's settings: uninstall it if you do not know it, or remove its permissions and background data.")

    private fun details(status: String, test: Boolean, adb: Boolean) = show {
        GuardAlertScreen(if (adb) "ADB shell" else "Chrome", "yuga.invalid", "guard-test.yuga.invalid", "HIGH_RISK", listOf("sample fact"),
            "This is very likely dangerous: ADB shell looked up a blocked site.", listOf("block_domain", "app_settings"), status, false,
            false, { words.getValue(it) }, {}, {}, {}, null, {}, testWarning = test, fromAdbShell = adb)
    }

    @Test fun testDomainFromAdbShell() {
        details("template", test = true, adb = true)
        rule.onNodeWithText("Test warning: this is not a real threat").assertIsDisplayed()
        rule.onNodeWithContentDescription("Verdict: High risk").assertExists()
        rule.onNodeWithText("Turn off USB and wireless debugging", substring = true).assertExists()
        assertEquals(0, text("uninstall"))
        assertEquals(emptyList<String>(), smallTargets()); shot("10_details_test_warning")
    }

    @Test fun rejectedLlamaKeepsTheTemplateAndSaysSo() {
        details("rejected_ungrounded", test = false, adb = false)
        assertEquals(0, text("Test warning")); assertEquals(1, text("uninstall"))
        rule.onNodeWithText("This is very likely dangerous", substring = true).assertExists()
        rule.onNodeWithText("Llama's text was rejected", substring = true).assertIsDisplayed()
        shot("11_details_llama_rejected")
    }
}
