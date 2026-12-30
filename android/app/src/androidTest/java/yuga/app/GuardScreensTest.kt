package yuga.app

import android.content.res.Configuration
import android.graphics.Bitmap
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import java.util.Locale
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
import yuga.app.ui.toUi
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

/** Draws [content] in English whatever language the phone's owner has chosen for the app. */
@Composable
internal fun InEnglish(content: @Composable () -> Unit) {
    val base = LocalContext.current
    val config = Configuration(LocalConfiguration.current).apply { setLocale(Locale.ENGLISH) }
    CompositionLocalProvider(LocalContext provides base.createConfigurationContext(config), LocalConfiguration provides config) { content() }
}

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
                Surface(color = MaterialTheme.colorScheme.background) { InEnglish(content) }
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

/** The main screens drawn in Hindi and Tamil, with sample data, including very large text. */
@RunWith(AndroidJUnit4::class)
class LanguageScreensTest {
    @get:Rule val rule = createComposeRule()
    private val now = System.currentTimeMillis()
    private fun alert(id: Long, label: String, verdict: String, signal: String) = GuardAlert(id, "p$id", label, null, "sample.example",
        "sample.example", verdict, "r", listOf(signal to "fact"), emptyList(), "headline", emptyList(), "template", now - id, now - id, 1, "{}")
    private val warnings = listOf(alert(1, "Chrome", "HIGH_RISK", "dns.known_bad"), alert(2, "WhatsApp", "SUSPICIOUS", "dns.brand_lookalike"))
    private val apps = listOf(AppDay("a", "Chrome", 40, 21, 1), AppDay("b", "Meesho", 20, 8, 0))

    private fun show(tag: String, scale: Float, content: @Composable () -> Unit) = rule.setContent {
        val base = LocalContext.current
        val config = Configuration(LocalConfiguration.current).apply { setLocale(Locale.forLanguageTag(tag)) }
        val d = LocalDensity.current
        CompositionLocalProvider(LocalContext provides base.createConfigurationContext(config), LocalConfiguration provides config,
            LocalDensity provides Density(d.density, scale)) {
            YugaTheme(false, ThemeMode.Dark, reduceMotion = true) { Surface(color = MaterialTheme.colorScheme.background) { content() } }
        }
    }

    private fun shot(name: String) {
        val dir = InstrumentationRegistry.getInstrumentation().targetContext.getExternalFilesDir("shots")!!
        java.io.File(dir, "$name.png").outputStream().use { rule.onRoot().captureToImage().asAndroidBitmap().compress(Bitmap.CompressFormat.PNG, 100, it) }
    }

    private fun home(tag: String, scale: Float = 1f) {
        show(tag, scale) { GuardHome(GuardState(running = true, startedMs = now), false, warnings, apps, 44, 9, null, emptyList(),
            GuardActions({}, {}, {}, {}, {}, {}, {}), now) }
        shot("lang_${tag}_home_${(scale * 10).toInt()}")
    }

    private fun details(tag: String, scale: Float = 1f) {
        show(tag, scale) {
            GuardAlertScreen("ADB shell", "yuga.invalid", "guard-test.yuga.invalid", "HIGH_RISK",
                listOf("ADB shell looked up guard-test.yuga.invalid, which is on a list of known phishing sites",
                    "this is the first time ADB shell looked up yuga.invalid"),
                "High risk: an app on your phone contacted a dangerous site.", listOf("a", "b"), "rejected_ungrounded", false, false,
                { if (it == "a") "Block this domain in Expose's Network Guard, so no app on this phone can reach it."
                  else "If money or an account was affected, call 1930 or report at cybercrime.gov.in." },
                {}, {}, {}, null, {}, testWarning = true, fromAdbShell = true)
        }
        shot("lang_${tag}_details_${(scale * 10).toInt()}")
    }

    private fun settings(tag: String) {
        show(tag, 1f) { SettingsScreen(SettingsState(ThemeMode.System, false, 1f, true, true, "", listOf("v"), null),
            SettingsActions({}, {}, {}, {}, {}, {}), GuardSettings()) }
        shot("lang_${tag}_settings")
    }

    @Test fun hindiHome() = home("hi")
    @Test fun hindiHomeLarge() = home("hi", 2f)
    @Test fun hindiDetails() = details("hi")
    @Test fun hindiSettings() = settings("hi")
    @Test fun tamilHome() = home("ta")
    @Test fun tamilHomeLarge() = home("ta", 2f)
    @Test fun tamilDetails() = details("ta")
    @Test fun tamilSettings() = settings("ta")
    @Test fun englishDetails() = details("en")
}

/** Every catalogue sentence has Hindi and Tamil, and saved English warnings are shown in them. */
@RunWith(AndroidJUnit4::class)
class LanguageTest {
    private val base = InstrumentationRegistry.getInstrumentation().targetContext
    private fun ctx(tag: String) = base.createConfigurationContext(android.content.res.Configuration(base.resources.configuration)
        .apply { setLocale(java.util.Locale.forLanguageTag(tag)) })

    @Test fun savedEnglishSentencesAreShownInTheChosenLanguage() {
        for ((tag, script) in listOf("hi" to "[\u0900-\u097F]", "ta" to "[\u0B80-\u0BFF]")) {
            val c = ctx(tag); val s = Regex(script)
            for (english in listOf("High risk: an app on your phone contacted a dangerous site.", "Warnings today",
                    "ADB shell looked up guard-test.yuga.invalid, which is on a list of known phishing sites",
                    "This network's DNS server changed from 192.168.1.1 to 45.77.10.10.", "44 sites checked",
                    "1. Block this domain in Expose's Network Guard, so no app on this phone can reach it.")) {
                val out = yuga.app.ui.Tr.of(c, english)
                assertTrue("$tag not translated: $english -> $out", s.containsMatchIn(out))
            }
            assertTrue(yuga.app.ui.Tr.of(c, "ADB shell looked up bad.example, which is on a list of known phishing sites").contains("bad.example"))
            // names and ordinary words are left alone
            for (keep in listOf("WhatsApp", "guard-test.yuga.invalid", "Last warning from your bank", "Block your card now"))
                assertEquals(keep, yuga.app.ui.Tr.of(c, keep))
            assertTrue(s.containsMatchIn(yuga.app.ui.Tr.f(c, "Block {0}", "bad.example")))
        }
        assertEquals("Warnings today", yuga.app.ui.Tr.of(ctx("en"), "Warnings today"))
    }
}

/** The message result screen in Tamil: reasons, headline and actions are translated; the person's message is not. */
@RunWith(AndroidJUnit4::class)
class LanguageResultTest {
    @get:Rule val rule = createComposeRule()

    @Test fun tamilMessageResult() {
        val app = InstrumentationRegistry.getInstrumentation().targetContext.applicationContext as YugaApp
        val message = "உங்கள் வங்கிக் கணக்கு இன்று முடக்கப்படும். உடனே KYC புதுப்பிக்கவும்: http://sbi-kyc-help.top/login"
        val ev = app.container.engine.analyze(message)
        val ui = ResultState(ev, ev.template, "template", false, null).toUi(app.container)
        rule.setContent {
            val base = LocalContext.current
            val config = Configuration(LocalConfiguration.current).apply { setLocale(Locale.forLanguageTag("ta")) }
            CompositionLocalProvider(LocalContext provides base.createConfigurationContext(config), LocalConfiguration provides config) {
                YugaTheme(false, ThemeMode.Dark, reduceMotion = true) {
                    Surface(color = MaterialTheme.colorScheme.background) { yuga.app.ui.ResultScreen(ui, {}, {}) }
                }
            }
        }
        rule.onNodeWithText("ஏன் இந்த முடிவு").assertExists()
        assertEquals(0, rule.onAllNodesWithText("Why this verdict").fetchSemanticsNodes().size)
        for (reason in ui.reasons) assertEquals("reason still in English: $reason", 0, rule.onAllNodesWithText(reason).fetchSemanticsNodes().size)
        val dir = InstrumentationRegistry.getInstrumentation().targetContext.getExternalFilesDir("shots")!!
        java.io.File(dir, "lang_ta_result.png").outputStream().use { rule.onRoot().captureToImage().asAndroidBitmap().compress(Bitmap.CompressFormat.PNG, 100, it) }
    }
}

/**
 * Every main screen in Tamil and Hindi: no English words may be on it. Names (apps, sites, Expose, Llama, UPI...),
 * numbers and web addresses are allowed.
 */
@RunWith(AndroidJUnit4::class)
class NoEnglishTest {
    @get:Rule val rule = createComposeRule()
    private val app get() = InstrumentationRegistry.getInstrumentation().targetContext.applicationContext as YugaApp

    private val names = Regex("https?://\\S+|\\S+\\.(top|com|in|invalid|example|xyz|online|click)\\S*|\\b(Expose|Llama|Chrome|WhatsApp|" +
        "Meesho|ADB|shell|OTP|PIN|CVV|KYC|UPI|SMS|PAN|APK|CBI|TRAI|SBI|FD|RS|Rs|Wi-Fi|DNS|Private|Automatic|Off|Usage|access|Android|" +
        "Telegram|AnyDesk|TeamViewer|Netflix|Flipkart|Boat|Earphones|Tata|Safari|Amazon|Paytm|Uber|Ramesh|Redbus|Python|EB|Lite|" +
        "Google|CIBIL|State|India|Post|Bank|of|Baroda|Vi|PHC|Velachery|Chakshu|APK|e-challan|English|MB|km|sbi|co|verify|kyc|paypa1|bit|ly|l|" +
        "login|punycode|IP|SIM|AI)\\b")

    private fun english(tag: String, name: String, content: @Composable () -> Unit) {
        rule.setContent {
            val base = LocalContext.current
            val config = Configuration(LocalConfiguration.current).apply { setLocale(Locale.forLanguageTag(tag)) }
            CompositionLocalProvider(LocalContext provides base.createConfigurationContext(config), LocalConfiguration provides config) {
                YugaTheme(false, ThemeMode.Dark, reduceMotion = true) { Surface(color = MaterialTheme.colorScheme.background) { content() } }
            }
        }
        rule.waitForIdle()
        val left = rule.onAllNodes(SemanticsMatcher.keyIsDefined(SemanticsProperties.Text), useUnmergedTree = true).fetchSemanticsNodes()
            .flatMap { n -> n.config[SemanticsProperties.Text].map { it.text } }
            .filter { Regex("[A-Za-z]{2,}").containsMatchIn(names.replace(it, "")) }.distinct()
        val dir = app.getExternalFilesDir("shots")!!
        java.io.File(dir, "full_${tag}_$name.png").outputStream().use { rule.onRoot().captureToImage().asAndroidBitmap().compress(Bitmap.CompressFormat.PNG, 100, it) }
        assertEquals("$tag $name still shows English", emptyList<String>(), left)
    }

    private val learn get() = yuga.app.ui.LearnContent.parse(app.assets.open("learn.json").use { String(it.readBytes()) })
    private fun home() = @Composable { yuga.app.ui.HomeScreen(yuga.app.ui.HomeStats(4, 2, true), emptyList(), learn.tips[0], true, {}, {}, {}, {}) }
    private fun input() = @Composable { yuga.app.ui.ComposeCheckScreen("", {}, {}, {}, {}) }
    private fun history() = @Composable { yuga.app.ui.HistoryScreen(emptyList(), true, {}, {}, System.currentTimeMillis()) }
    private fun settings() = @Composable { SettingsScreen(SettingsState(ThemeMode.System, false, 1f, true, true, "status", listOf("v"), 5.0),
        SettingsActions({}, {}, {}, {}, {}, {}), GuardSettings()) }
    private fun lessons() = @Composable { yuga.app.ui.LearnScreen(learn, 0) {} }
    private fun onboarding() = @Composable { yuga.app.ui.OnboardingScreen({}) }
    private fun result() = @Composable {
        val ev = app.container.engine.analyze("Dear customer, your SBI KYC has expired and your account will be blocked today. Update now: http://sbi-kyc-update.top/verify")
        val ui = ResultState(ev, ev.template, "template", false, null).toUi(app.container)
        yuga.app.ui.ResultScreen(ui.copy(message = null, links = emptyList()), {}, {})   // the person's own message is never translated
    }

    @Test fun taHome() = english("ta", "home", home())
    @Test fun taInput() = english("ta", "input", input())
    @Test fun taResult() = english("ta", "result", result())
    @Test fun taHistory() = english("ta", "history", history())
    @Test fun taSettings() = english("ta", "settings", settings())
    @Test fun taLearn() = english("ta", "learn", lessons())
    @Test fun taWelcome() = english("ta", "welcome", onboarding())
    @Test fun hiHome() = english("hi", "home", home())
    @Test fun hiResult() = english("hi", "result", result())
    @Test fun hiLearn() = english("hi", "learn", lessons())
    @Test fun hiSettings() = english("hi", "settings", settings())
}
