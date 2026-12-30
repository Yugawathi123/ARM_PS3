package yuga.app

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import yuga.app.ui.NetworkScreen
import android.Manifest
import android.content.pm.PackageManager
import android.net.VpnService
import android.provider.Settings
import androidx.compose.runtime.collectAsState
import yuga.app.guard.DnsVpnService
import yuga.app.guard.GuardRuntime
import yuga.app.guard.GuardNotifier
import yuga.app.ui.GuardActions
import yuga.app.ui.GuardAlertScreen
import yuga.app.ui.GuardHome
import yuga.app.ui.GuardSimulationScreen
import yuga.app.sms.FlagPolicy
import yuga.app.sms.SmsAlert
import yuga.app.sms.SmsSetting
import yuga.app.ui.SmsSettings
import yuga.app.ui.GuardWarningsScreen
import yuga.app.ui.GuardAppsScreen
import yuga.app.ui.GuardAboutScreen
import yuga.app.ui.GuardSettings
import android.content.ActivityNotFoundException
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.telecom.TelecomManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.statusBars
import androidx.compose.foundation.layout.windowInsetsTopHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.SnackbarResult
import yuga.app.ui.Text
import yuga.app.ui.Tr
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import kotlinx.coroutines.launch
import yuga.app.ui.ActionKind
import yuga.app.ui.ComposeCheckScreen
import yuga.app.ui.ExposeIcons
import yuga.app.ui.HistoryScreen
import yuga.app.ui.HomeScreen
import yuga.app.ui.LearnScreen
import yuga.app.ui.LocalReduceMotion
import yuga.app.ui.OnboardingScreen
import yuga.app.ui.ResultScreen
import yuga.app.ui.ScanningScreen
import yuga.app.ui.SettingsActions
import yuga.app.ui.SettingsScreen
import yuga.app.ui.SettingsState
import yuga.app.ui.UiAction
import yuga.app.ui.YugaTheme
import yuga.app.ui.homeStats
import yuga.app.ui.motion
import yuga.app.ui.toEntry
import yuga.app.ui.toUi

/** Versions shown in Settings, so a screenshot says exactly which models and rules produced a result. */
class BuildConfigInfo(val lines: List<String>)

class MainActivity : ComponentActivity() {
    private companion object { const val ADB_SHELL_UID = 2000 }        // android.os.Process.SHELL_UID
    private val vm: MainViewModel by viewModels()

    override fun attachBaseContext(newBase: Context) = super.attachBaseContext(Lang.wrap(newBase))

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        val info = buildInfo()
        if (savedInstanceState == null) handle(intent)
        // Guard was on when the app or phone last stopped: start it again if the VPN permission still holds.
        // Also when Android restores the app from Recents (after an update or a kill), not only on a fresh start.
        if (!vm.guardState.value.running && (application as YugaApp).container.prefs.getBoolean("guard_on", false)) {
            if (VpnService.prepare(this) == null) runCatching { DnsVpnService.start(this) }.onFailure { vm.wantGuard(false) }
            else vm.wantGuard(false)
        } else if (vm.guardWanted && !vm.guardState.value.running) vm.wantGuard(false)   // revoked while the app was open
        setContent {
            YugaTheme(vm.highContrast, vm.themeMode, vm.textScale) {
                if (!vm.onboarded) OnboardingScreen(vm::finishOnboarding) else App(info)
            }
        }
    }

    @Composable
    private fun App(info: BuildConfigInfo) {
        val snack = remember { SnackbarHostState() }
        val scope = rememberCoroutineScope()
        LaunchedEffect(vm.message) { vm.message?.let { snack.showSnackbar(Tr.of(this@MainActivity, it)); vm.message = null } }
        val clipHasText = clipboardHasText()
        val entries = vm.history.map { it.toEntry() }

        Scaffold(
            snackbarHost = { SnackbarHost(snack) },
            containerColor = MaterialTheme.colorScheme.background,
            bottomBar = {
                NavigationBar {
                    listOf(Tab.Home to ExposeIcons.Home, Tab.Network to ExposeIcons.Network, Tab.Learn to ExposeIcons.Learn, Tab.History to ExposeIcons.Clock,
                        Tab.Settings to ExposeIcons.Sliders).forEach { (t, icon) ->
                        NavigationBarItem(selected = vm.tab == t, onClick = { vm.tab = t },
                            icon = { Icon(icon, null) }, label = { Text(t.name) })
                    }
                }
            },
        ) { pad ->
            Box(Modifier.fillMaxSize().padding(bottom = pad.calculateBottomPadding())) {
                val reduce = LocalReduceMotion.current
                AnimatedContent(vm.tab, label = "tab", transitionSpec = {
                    if (reduce) fadeIn(motion(0)) togetherWith fadeOut(motion(0))
                    else {
                        val dir = if (targetState.ordinal > initialState.ordinal) 1 else -1
                        (slideInHorizontally(motion(300)) { it / 6 * dir } + fadeIn(motion(300))) togetherWith
                                (slideOutHorizontally(motion(250)) { -it / 6 * dir } + fadeOut(motion(200)))
                    }
                }) { tab ->
                    if (vm.smsWarning != null) SmsWarningPage() else when (tab) {
                        Tab.Home -> HomeTab(clipHasText, entries)
                        Tab.Network -> NetworkTab()
                        Tab.Learn -> LearnScreen(vm.learn, vm.quizBest, vm::recordQuiz)
                        Tab.History -> HistoryScreen(entries, vm.saveHistory, onDelete = { h ->
                            vm.hideHistory(h.id)
                            scope.launch {
                                val r = snack.showSnackbar(Tr.of(this@MainActivity, "Check deleted"), Tr.of(this@MainActivity, "Undo"), duration = SnackbarDuration.Short)
                                if (r == SnackbarResult.ActionPerformed) vm.loadHistory() else vm.deleteHistory(h.id)
                            }
                        }, onClearAll = { vm.clearHistory() })
                        Tab.Settings -> {
                            LaunchedEffect(Unit) { vm.refreshLlamaStatus() }
                            val notify = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { }
                            val sms = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
                                vm.switchSms(granted)
                                if (!granted) vm.message = "Without the SMS permission, new messages are not checked. You can still paste or share them."
                                else if (Build.VERSION.SDK_INT >= 33) notify.launch(Manifest.permission.POST_NOTIFICATIONS)
                            }
                            smsPermission = { sms.launch(Manifest.permission.RECEIVE_SMS) }
                            if (vm.captureOpen) CaptureView() else SimulationOr {
                              LaunchedEffect(Unit) { vm.refreshGuard() }
                              SettingsScreen(
                                SettingsState(vm.themeMode, vm.highContrast, vm.textScale, vm.llamaEnabled, vm.saveHistory,
                                    vm.llamaStatus, info.lines, vm.lastCheckMs),
                                SettingsActions(vm::setTheme, vm::toggleHighContrast, vm::setTextSize, vm::toggleLlama,
                                    vm::toggleSaveHistory, replayOnboarding = { vm.replayOnboarding() }),
                                GuardSettings(vm.quietHours, vm.usage, vm.usageAccess, vm.blockedDomains, vm.simulating,
                                    setQuiet = { vm.changeQuiet(it) },
                                    askUsageAccess = { safeStart(Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS)) },
                                    unblock = { vm.unblock(it) }, clearLog = { vm.clearGuardLog() },
                                    demo = { vm.runSimulation() }, capture = { vm.captureOpen = true }),
                                SmsSettings(vm.smsAuto, toggle = { on -> if (!on) vm.switchSms(false) else askSms() },
                                    deleteAll = { vm.deleteAllData { vm.message = "All saved data was deleted."; recreate() } }),
                              )
                            }
                        }
                    }
                }
                // Status-bar strip: scrolled content must not run under the clock and battery icons
                Box(Modifier.fillMaxWidth().windowInsetsTopHeight(WindowInsets.statusBars)
                    .background(MaterialTheme.colorScheme.background.copy(alpha = 0.92f)))
            }
        }
    }

    /**
     * Network tab: the DNS Guard's main page and its "See all" and "How Guard works" pages. The capture check is under
     * Settings (the system file picker; no storage permission, the app only sees the one file chosen).
     */
    @Composable
    private fun NetworkTab() {
        val st by vm.guardState.collectAsState()
        LaunchedEffect(st.changes / 20, st.running, st.alertsNew) { vm.refreshGuard() }
        LaunchedEffect(Unit) { vm.refreshGuard() }
        val vpn = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
            if (r.resultCode == RESULT_OK) DnsVpnService.start(this) else { vm.wantGuard(false); vm.message = "The Guard needs the VPN permission to see lookups." }
        }
        fun startGuard() { VpnService.prepare(this)?.let { vpn.launch(it) } ?: DnsVpnService.start(this) }
        val notif = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { startGuard() }
        val alert = vm.openAlert
        when {
            alert != null -> {
                BackHandler { vm.closeAlert() }
                val shown = vm.alertShown
                // data-use alerts have no site to block and nothing for the Llama DNS prompt to read
                val usageAlert = alert.domain.startsWith(GuardRuntime.USAGE_KEY)
                val linked = alert.domain.startsWith(GuardRuntime.LINKED_KEY)
                val site = if (linked) alert.qname else alert.domain
                GuardAlertScreen(alert.label, site, if (alert.app == "network") alert.domain else alert.qname, alert.verdict, alert.signals.map { it.second },
                    shown?.headline ?: alert.headline, shown?.actionIds ?: alert.actionIds, vm.alertStatus, vm.alertExplaining,
                    site in vm.blockedDomains, vm::actionText, onBack = { vm.closeAlert() },
                    onExplain = if (usageAlert || linked) null else ({ vm.explainAlert() }), onBlock = if (alert.app == "network" || usageAlert) null else ({ vm.block(site) }),
                    onAppSettings = if (alert.app.contains('.') && !alert.app.startsWith("uid:")) ({ openAppSettings(alert.app) }) else null,
                    onDismiss = { vm.dismissAlert(alert.id) },
                    subtitle = if (usageAlert) "This app used much more data than usual" else null,
                    testWarning = vm.isTestName(alert.qname), fromAdbShell = alert.uid == ADB_SHELL_UID)
            }
            vm.netView == MainViewModel.NetView.Warnings -> {
                BackHandler { vm.netView = MainViewModel.NetView.Guard }
                GuardWarningsScreen(vm.guardAlerts, onOpen = { vm.showAlert(it) }, onBack = { vm.netView = MainViewModel.NetView.Guard })
            }
            vm.netView == MainViewModel.NetView.Apps -> {
                BackHandler { vm.netView = MainViewModel.NetView.Guard }
                GuardAppsScreen(vm.guardApps, vm.openedApp, vm.appDomains, { vm.toggleApp(it) }, onBack = { vm.netView = MainViewModel.NetView.Guard })
            }
            vm.netView == MainViewModel.NetView.About -> {
                BackHandler { vm.netView = MainViewModel.NetView.Guard }
                GuardAboutScreen(st.dnsChange, onBack = { vm.netView = MainViewModel.NetView.Guard })
            }
            else -> GuardHome(st, vm.guardWanted && !st.running && st.error == null, vm.guardAlerts, vm.guardApps, vm.sitesToday,
                vm.learnedDays, vm.openedApp, vm.appDomains, GuardActions(
                    toggle = { on ->
                        vm.wantGuard(on)
                        if (!on) DnsVpnService.stop(this)
                        else if (Build.VERSION.SDK_INT >= 33 && checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED)
                            notif.launch(Manifest.permission.POST_NOTIFICATIONS)
                        else startGuard()
                    },
                    openAlert = { vm.showAlert(it) },
                    privateDnsSettings = { safeStart(Intent(Settings.ACTION_WIRELESS_SETTINGS)) },
                    openApp = { vm.toggleApp(it) },
                    seeWarnings = { vm.netView = MainViewModel.NetView.Warnings },
                    seeApps = { vm.netView = MainViewModel.NetView.Apps },
                    about = { vm.netView = MainViewModel.NetView.About },
                ))
        }
    }

    /** The page behind an SMS warning notification. */
    @Composable
    private fun SmsWarningPage() {
        val w = vm.smsWarning ?: return
        BackHandler { vm.closeSmsWarning() }
        val st by vm.guardState.collectAsState()
        val vpn = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
            if (r.resultCode == RESULT_OK) { vm.wantGuard(true); DnsVpnService.start(this) }
        }
        val domain = w.domain?.let(FlagPolicy::defang) ?: ""
        val shown = vm.smsShown
        GuardAlertScreen("SMS warning", domain, listOfNotNull(domain.ifEmpty { null }, w.sender.ifEmpty { null }).joinToString("  ·  "),
            w.verdict, w.facts, shown?.headline ?: "", shown?.actionIds ?: emptyList(), vm.smsStatus, vm.smsExplaining,
            false, vm::smsActionText, onBack = { vm.closeSmsWarning() }, onExplain = { vm.explainSms() }, onBlock = null,
            onAppSettings = null, onDismiss = null,
            subtitle = if (w.domain != null) SmsAlert.TITLE_LINK else SmsAlert.TITLE_NO_LINK,
            note = if (!st.running && w.domain != null) "Network Guard is off. Turn it on to be warned if an app contacts this site." else null,
            extra = if (!st.running && w.domain != null) "Turn on Network Guard" to {
                val ask = VpnService.prepare(this)
                if (ask != null) vpn.launch(ask) else { vm.wantGuard(true); DnsVpnService.start(this) }
            } else null)
    }

    /** The demo (simulation) pages while one is open, else [other]. Nothing here is saved or notified. */
    @Composable
    private fun SimulationOr(other: @Composable () -> Unit) {
        val sim = vm.simulation
        var simOpen by remember { mutableStateOf<Int?>(null) }
        if (sim == null) { other(); return }
        val i = simOpen
        if (i != null && i < sim.size) {
            BackHandler { simOpen = null }
            val s = sim[i]
            val r = s.result
            GuardAlertScreen(s.app, r.domain, r.qname, r.verdict, r.signals.map { it.fact }, r.template.headline,
                r.template.actionIds, "template", false, false, vm::actionText, onBack = { simOpen = null },
                onExplain = null, onBlock = null, onAppSettings = null, onDismiss = null,
                footnote = "Demo, not a real alert: made-up site name, not real traffic.", testWarning = vm.isTestName(r.qname))
        } else {
            BackHandler { vm.closeSimulation() }
            GuardSimulationScreen(sim.map { it.app to it.result }, onOpen = { simOpen = it }, onBack = { vm.closeSimulation() })
        }
    }

    @Composable
    private fun CaptureView() {
        val pick = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri -> uri?.let { vm.checkCapture(it) } }
        val r = vm.netResult
        BackHandler { if (r != null || vm.netChecking) vm.newNetCheck() else vm.captureOpen = false }
        val ui = remember(r) { r?.toUi(vm.netFileName, vm.container.netBundle) }
        NetworkScreen(vm.netChecking, ui, onPick = { pick.launch(arrayOf("*/*")) }, onDemo = { vm.checkDemoCapture() },
            onNew = { vm.newNetCheck() }, onBack = { vm.captureOpen = false })
    }

    private var smsPermission: (() -> Unit)? = null
    private fun askSms() { smsPermission?.invoke() }

    private fun safeStart(i: Intent) { try { startActivity(i) } catch (_: Exception) { vm.message = "This phone has no such settings screen." } }
    private fun openAppSettings(pkg: String) = safeStart(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$pkg")))

    private enum class HomeStage { Home, Input, Scanning, Result }

    @Composable
    private fun HomeTab(clipHasText: Boolean, entries: List<yuga.app.ui.HistoryEntry>) {
        val r = vm.result
        val stage = when { vm.checking -> HomeStage.Scanning; r != null -> HomeStage.Result; vm.composing -> HomeStage.Input; else -> HomeStage.Home }
        if (stage != HomeStage.Home) BackHandler { vm.newCheck() }
        // The scan animation runs only while the real check runs; the result is revealed over 350 ms.
        AnimatedContent(stage, label = "home", transitionSpec = {
            (fadeIn(motion(350)) + scaleIn(motion(350), initialScale = 0.96f)) togetherWith fadeOut(motion(200))
        }) { s ->
            when (s) {
                HomeStage.Home -> HomeScreen(homeStats(entries, vm.saveHistory), entries, vm.learn.tipOfTheDay(), clipHasText,
                    onCheck = { vm.composing = true }, onPasteClipboard = { readClipboard()?.let { vm.check(it, "paste") } },
                    onSeeHistory = { vm.tab = Tab.History }, onLearn = { vm.tab = Tab.Learn })
                HomeStage.Input -> ComposeCheckScreen(vm.input, { vm.input = it }, { readClipboard()?.let { vm.input = it } },
                    { vm.check(vm.input, "paste") }, { vm.newCheck() })
                HomeStage.Scanning -> ScanningScreen()
                HomeStage.Result -> vm.result?.let { res ->
                    val ui = remember(res) { res.toUi(vm.container) }
                    ResultScreen(ui, ::act) { vm.newCheck() }
                }
            }
        }
    }

    /**
     * Whether the clipboard holds text, checked each time the app comes to the front. Only the description is read
     * (no "pasted from clipboard" notice); the text itself is read only when the user taps the chip.
     */
    @Composable
    private fun clipboardHasText(): Boolean {
        var has by remember { mutableStateOf(false) }
        val owner = LocalLifecycleOwner.current
        val cm = remember { getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager }
        DisposableEffect(owner) {
            fun refresh() { has = runCatching { cm.hasPrimaryClip() && cm.primaryClipDescription?.hasMimeType("text/*") == true }.getOrDefault(false) }
            val obs = LifecycleEventObserver { _, e -> if (e == Lifecycle.Event.ON_RESUME) refresh() }
            val l = ClipboardManager.OnPrimaryClipChangedListener { refresh() }
            owner.lifecycle.addObserver(obs)
            cm.addPrimaryClipChangedListener(l)
            onDispose { owner.lifecycle.removeObserver(obs); cm.removePrimaryClipChangedListener(l) }
        }
        return has
    }

    private fun readClipboard(): String? {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        return runCatching { cm.primaryClip?.getItemAt(0)?.coerceToText(this)?.toString() }.getOrNull()?.takeIf { it.isNotBlank() }
    }

    private fun act(a: UiAction) {
        val i = when (a.kind) {
            ActionKind.Dial -> Intent(Intent.ACTION_DIAL, Uri.parse(a.target))              // dialler, number filled in: no permission
            ActionKind.Web -> Intent(Intent.ACTION_VIEW, Uri.parse(a.target))                // the browser, not Expose, goes online
            ActionKind.BlockedNumbers -> runCatching {
                (getSystemService(Context.TELECOM_SERVICE) as TelecomManager).createManageBlockedNumbersIntent()
            }.getOrNull() ?: Intent(Intent.ACTION_DIAL)
            ActionKind.Info -> return
        }
        try { startActivity(i) } catch (_: ActivityNotFoundException) {
            vm.message = if (a.kind == ActionKind.BlockedNumbers) "Open your messages app, tap the sender, and choose Block."
                else "No app on this phone can open this."
        } catch (_: SecurityException) {
            vm.message = "Open your messages app, tap the sender, and choose Block."
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handle(intent)
    }

    /** Tier-0 ingestion only: text the user explicitly shares to Expose or selects and sends with "Check with Expose". */
    private fun handle(i: Intent?) {
        SmsAlert.warningFrom(i)?.let { vm.showSmsWarning(it); i?.removeExtra(SmsAlert.EXTRA); return }
        i?.getLongExtra(GuardNotifier.EXTRA_ALERT, -1L)?.takeIf { it >= 0 }?.let { id ->
            vm.tab = Tab.Network
            if (id > 0) vm.openAlertById(id)
            return
        }
        val (text, source) = when (i?.action) {
            Intent.ACTION_SEND -> i.getCharSequenceExtra(Intent.EXTRA_TEXT)?.toString() to "share"
            Intent.ACTION_PROCESS_TEXT -> i.getCharSequenceExtra(Intent.EXTRA_PROCESS_TEXT)?.toString() to "selection"
            else -> null to ""
        }
        if (!text.isNullOrBlank()) {
            vm.tab = Tab.Home
            vm.newCheck()
            vm.check(text, source)
        }
    }

    private fun buildInfo(): BuildConfigInfo {
        val c = vm.container
        val pi = packageManager.getPackageInfo(packageName, 0)
        val code = if (Build.VERSION.SDK_INT >= 28) pi.longVersionCode else @Suppress("DEPRECATION") pi.versionCode.toLong()
        val lines = ArrayList<String>()
        lines += "App $packageName ${pi.versionName} ($code)"
        lines += "Assets from commit ${c.manifest.optString("git_commit", "?")}, copied ${c.manifest.optString("copied_at", "?")}"
        runCatching {
            val bv = c.engine.bundleVersions
            bv.keys().forEach { k -> lines += "$k: ${bv.get(k)}" }
        }
        c.manifest.optJSONObject("files")?.let { f -> f.keys().forEach { k -> lines += "$k sha256 ${f.getString(k).take(16)}" } }
        lines += "Explanation prompt ${c.explain.promptVersion}, action catalog ${c.explain.catalogVersion}"
        return BuildConfigInfo(lines)
    }
}
