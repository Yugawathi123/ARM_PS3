package yuga.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import threat.dns.DnsResult
import yuga.app.guard.AppDay
import yuga.app.guard.DomainRow
import yuga.app.guard.GuardPhase
import yuga.app.guard.UsageRule
import yuga.app.guard.GuardAlert
import yuga.app.guard.GuardState
import yuga.app.guard.GuardRuntime
import java.text.DateFormat
import java.util.Date

fun verdictOf(code: String) = Verdict.entries.firstOrNull { it.code == code } ?: Verdict.Inconclusive

fun guardSub(v: Verdict) = when (v) {
    Verdict.High -> "Very likely malware or a phishing site"
    Verdict.Suspicious -> "Warning signs in what this app looked up"
    else -> v.sub
}

private fun clock(ms: Long) = DateFormat.getTimeInstance(DateFormat.SHORT).format(Date(ms))
private fun time(ms: Long) = DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(ms))

/** Callbacks of the Network tab pages. */
class GuardActions(
    val toggle: (Boolean) -> Unit, val openAlert: (GuardAlert) -> Unit, val privateDnsSettings: () -> Unit,
    val openApp: (String) -> Unit, val seeWarnings: () -> Unit, val seeApps: () -> Unit, val about: () -> Unit,
)

private const val APPS_SUBTITLE = "Apps that used the network while Guard was on"

@Composable
fun GuardHome(
    s: GuardState, wanted: Boolean, alerts: List<GuardAlert>, apps: List<AppDay>, sitesToday: Int, learnedDays: Int?,
    openedApp: String?, domains: List<DomainRow>, a: GuardActions, now: Long = System.currentTimeMillis(),
) {
    val phase = GuardPhase.of(s.running, s.privateDns, learnedDays)
    val today = GuardText.today(alerts, now)
    val starting = wanted && !s.running
    val paused = phase == GuardPhase.PAUSED && s.running
    val tappable = s.running && !paused && today.isNotEmpty()
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
        GradientHeader {
            Spacer(Modifier.statusBarsPadding())
            Text("Network Guard", color = Color.White, style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold,
                modifier = Modifier.semantics { heading() })
            Spacer(Modifier.height(16.dp))
            Column(Modifier.fillMaxWidth().background(Color.White.copy(alpha = 0.15f), RoundedCornerShape(20.dp)).padding(16.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(when {
                        !s.running -> ExposeIcons.Shield
                        paused || today.isNotEmpty() -> ExposeIcons.Warning
                        else -> ExposeIcons.ShieldCheck
                    }, null, tint = Color.White, modifier = Modifier.size(40.dp))
                    // the word takes the room left over, so a long word wraps and never squeezes the switch
                    Text(if (s.running || wanted) "On" else "Off", color = Color.White, style = MaterialTheme.typography.titleMedium,
                        textAlign = TextAlign.End, modifier = Modifier.weight(1f).padding(start = 8.dp))
                    Spacer(Modifier.width(8.dp))
                    Switch(checked = s.running || wanted, onCheckedChange = a.toggle,
                        modifier = Modifier.heightIn(min = 48.dp).semantics { contentDescription = "Network Guard" })
                }
                // the words get the card's full width, so large text wraps instead of squeezing next to the switch
                Box(Modifier.fillMaxWidth().then(if (tappable) Modifier.clickable(onClick = a.seeWarnings).heightIn(min = 48.dp) else Modifier),
                    contentAlignment = Alignment.CenterStart) {
                    Text(GuardText.status(s.running, starting, paused, today.size), color = Color.White,
                        style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold, modifier = Modifier.padding(vertical = 4.dp))
                }
                if (s.running && !paused) Text(GuardText.sites(sitesToday), color = Color.White, style = MaterialTheme.typography.bodySmall)
                if (s.running && phase == GuardPhase.LEARNING) Text("Dangerous sites are already flagged. Still learning your usual " +
                    "data use: day ${(learnedDays ?: 0) + 1} of ${UsageRule.LEARNING_DAYS}.",
                    color = Color.White, style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(top = 4.dp))
            }
        }
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            s.error?.let { if (!s.running) Notice("The Guard stopped: $it") }
            s.privateDns?.let {
                ExposeCard {
                    SectionTitle("Private DNS is on")
                    Text("Your phone sends site names straight to $it, so the Guard can't see them. To use the Guard, set " +
                        "Private DNS to Automatic or Off.", style = MaterialTheme.typography.bodyMedium)
                    TextButton(onClick = a.privateDnsSettings, modifier = Modifier.heightIn(min = 48.dp)) { Text("Open network settings") }
                }
            }

            Heading("Warnings today", if (alerts.isEmpty()) null else a.seeWarnings, "See all warnings")
            if (today.isEmpty()) Text("No warnings today.", style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
            today.take(3).forEach { al -> WarningRow(al, clock(al.lastMs)) { a.openAlert(al) } }

            Heading("App activity", if (apps.isEmpty()) null else a.seeApps, "See all apps")
            Text(APPS_SUBTITLE, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            if (apps.isEmpty()) Text("No app activity yet today.", style = MaterialTheme.typography.bodyMedium)
            else AppList(apps.take(3), openedApp, domains, a.openApp)

            TextButton(onClick = a.about, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text("How Guard works and its limits") }
        }
    }
}

/** Every saved warning (dismissed ones stay dismissed): today's, then "Earlier". */
@Composable
fun GuardWarningsScreen(alerts: List<GuardAlert>, onOpen: (GuardAlert) -> Unit, onBack: () -> Unit, now: Long = System.currentTimeMillis()) {
    SubPage("Warnings", onBack) {
        val today = GuardText.today(alerts, now)
        val earlier = GuardText.earlier(alerts, now)
        SectionTitle("Today")
        if (today.isEmpty()) Text("No warnings today.", style = MaterialTheme.typography.bodyMedium)
        today.forEach { al -> WarningRow(al, clock(al.lastMs)) { onOpen(al) } }
        if (earlier.isNotEmpty()) SectionTitle("Earlier")
        earlier.forEach { al -> WarningRow(al, time(al.lastMs)) { onOpen(al) } }
    }
}

@Composable
fun GuardAppsScreen(apps: List<AppDay>, openedApp: String?, domains: List<DomainRow>, onOpenApp: (String) -> Unit, onBack: () -> Unit) {
    SubPage("App activity", onBack) {
        Text("$APPS_SUBTITLE today. Tap an app to see its sites.", style = MaterialTheme.typography.bodyMedium)
        if (apps.isEmpty()) Text("No app activity yet today.", style = MaterialTheme.typography.bodyMedium)
        else AppList(apps, openedApp, domains, onOpenApp)
    }
}

/** What the Guard does and does not do: every limit, in short words. */
@Composable
fun GuardAboutScreen(dnsChange: String?, onBack: () -> Unit) {
    SubPage("How Guard works", onBack) {
        ExposeCard {
            SectionTitle("What it does")
            listOf("Checks the names of the sites your apps contact (DNS), and notes which app asked.",
                "Flags known scam sites, fake brand names, computer-made malware addresses and networks that redirect you.",
                "All checks happen on this phone. Nothing is uploaded.",
                "At most one notification per app per hour.",
            ).forEach { Line(it) }
        }
        ExposeCard {
            SectionTitle("Its limits")
            listOf("It never sees pages, messages or passwords. It installs no certificates and opens no encrypted traffic.",
                "It can miss new threats. No warnings does not guarantee you are safe.",
                "A regular timer or a changed DNS server alone gives no warning.",
                "Apps with their own encrypted DNS are not seen. With a Private DNS server set on the phone, nothing is seen.",
                "Some apps show as \"Unknown app\".",
                "If your phone already encrypts DNS (Private DNS on Automatic), the Guard keeps it encrypted when the network supports it.",
                "Its log is encrypted, keeps site names only and is deleted after 30 days.",
            ).forEach { Line(it) }
        }
        dnsChange?.let {
            Text("Note, not a warning: ${it.replaceFirstChar { ch -> ch.uppercase() }}.", style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun SubPage(title: String, onBack: () -> Unit, content: @Composable ColumnScope.() -> Unit) {
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).statusBarsPadding().padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onBack, modifier = Modifier.size(48.dp)) { Icon(ExposeIcons.Back, "Back") }
            Text(title, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold, modifier = Modifier.semantics { heading() })
        }
        content()
    }
}

/** Heading with "See all" beside it, or under it when large text or a long language leaves no room. */
@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun Heading(title: String, onSeeAll: (() -> Unit)?, seeAllLabel: String) =
    FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        SectionTitle(title, Modifier.align(Alignment.CenterVertically))
        if (onSeeAll != null) TextButton(onClick = onSeeAll,
            modifier = Modifier.heightIn(min = 48.dp).semantics { contentDescription = seeAllLabel }) { Text("See all") }
    }

@Composable
private fun WarningRow(al: GuardAlert, whenText: String, onClick: () -> Unit) {
    val v = verdictOf(al.verdict)
    ExposeCard(Modifier.clickable(onClick = onClick)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            VerdictDot(v, 32.dp)
            Spacer(Modifier.width(10.dp))
            Column(Modifier.weight(1f)) {
                Text(al.label, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                Text(GuardText.reason(al.signals.map { it.first }, al.domain.startsWith(GuardRuntime.USAGE_KEY)),
                    style = MaterialTheme.typography.bodyMedium)
                Text(tr(v.label) + " - " + whenText, style = MaterialTheme.typography.bodySmall, color = v.colors().fg)
            }
            Icon(ExposeIcons.Arrow, null)
        }
    }
}

@Composable
private fun AppList(apps: List<AppDay>, openedApp: String?, domains: List<DomainRow>, onOpen: (String) -> Unit) = ExposeCard {
    apps.forEach { ap ->
        Column(Modifier.fillMaxWidth().clickable { onOpen(ap.app) }.heightIn(min = 48.dp).padding(vertical = 4.dp)) {
            Text(ap.label, style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.SemiBold)
            Text(GuardText.sites(ap.domains), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            if (ap.alerts > 0) Pill(if (ap.alerts == 1) "1 warning" else "${ap.alerts} warnings", ExposeIcons.Warning)
        }
        if (openedApp == ap.app) domains.forEach { DomainLine(it) }
    }
}

@Composable
private fun Notice(t: String) = ExposeCard(container = MaterialTheme.colorScheme.errorContainer) {
    Text(t, color = MaterialTheme.colorScheme.onErrorContainer, style = MaterialTheme.typography.bodyMedium)
}

@Composable
private fun Line(t: String) = Row(Modifier.padding(vertical = 3.dp)) {
    Icon(ExposeIcons.Arrow, null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(16.dp).padding(top = 2.dp))
    Spacer(Modifier.width(8.dp))
    Text(t, style = MaterialTheme.typography.bodyMedium)
}

@Composable
private fun DomainLine(d: DomainRow) {
    val v = d.verdict?.let(::verdictOf)
    val color = v?.colors()?.fg ?: MaterialTheme.colorScheme.onSurfaceVariant
    Column(Modifier.fillMaxWidth().padding(start = 12.dp, top = 4.dp, bottom = 4.dp)) {
        Text(d.domain, style = MaterialTheme.typography.bodyMedium)
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(v?.icon ?: ExposeIcons.Check, null, tint = color, modifier = Modifier.size(14.dp))
            Spacer(Modifier.width(4.dp))
            Text(tr(v?.label ?: "Normal") + " - " + (if (d.lookups == 1) trf("checked once") else trf("checked {0} times", d.lookups)) +
                ", " + trf("last {0}", clock(d.lastMs)), style = MaterialTheme.typography.bodySmall, color = color)
        }
    }
}

/** One alert: what happened, why (signal facts), what to do; "Why this alert" asks the on-device Llama. */
@Composable
fun GuardAlertScreen(
    title: String, domain: String, qname: String, verdict: String, facts: List<String>, headline: String, actionIds: List<String>,
    status: String, explaining: Boolean, isBlocked: Boolean, actionText: (String) -> String,
    onBack: () -> Unit, onExplain: (() -> Unit)?, onBlock: (() -> Unit)?, onAppSettings: (() -> Unit)?, onDismiss: (() -> Unit)?,
    footnote: String? = null, subtitle: String? = null, testWarning: Boolean = false, fromAdbShell: Boolean = false, extra: Pair<String, () -> Unit>? = null, note: String? = null,
) {
    val v = verdictOf(verdict)
    val c = v.colors()
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
        Column(Modifier.fillMaxWidth().background(c.container, RoundedCornerShape(bottomStart = 32.dp, bottomEnd = 32.dp))
            .statusBarsPadding().padding(16.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                IconButton(onClick = onBack, modifier = Modifier.size(48.dp)) { Icon(ExposeIcons.Back, "Back", tint = c.fg) }
                Text(title, style = MaterialTheme.typography.titleMedium, color = c.fg, maxLines = 1, modifier = Modifier.semantics { heading() })
            }
            if (testWarning) ExposeCard(container = MaterialTheme.colorScheme.secondaryContainer) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(ExposeIcons.Info, null, tint = MaterialTheme.colorScheme.onSecondaryContainer)
                    Spacer(Modifier.width(8.dp))
                    Text(GuardText.TEST_WARNING, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onSecondaryContainer)
                }
            }
            if (v.band != null) RiskGauge(v, Modifier.padding(horizontal = 32.dp))
            Spacer(Modifier.height(8.dp))
            VerdictBadge(v, large = true)
            Text(subtitle ?: guardSub(v), color = c.fg, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(top = 6.dp))
        }
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            ExposeCard {
                Text(headlineText(headline, v.sub), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                Spacer(Modifier.height(6.dp))
                Text(qname, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                if (englishUi()) when {
                    status == "validated" -> Pill(GuardText.author(status), ExposeIcons.Lock)
                    GuardText.llamaFailed(status) -> Row(Modifier.padding(top = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                        Icon(ExposeIcons.Warning, null)
                        Spacer(Modifier.width(8.dp))
                        Text(GuardText.author(status), style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.Bold)
                    }
                    else -> Text(GuardText.author(status), style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            ExposeCard {
                SectionTitle("Why this alert")
                facts.forEach { Line(it.replaceFirstChar { ch -> ch.uppercase() } + ".") }
                if (onExplain != null && englishUi()) {
                    Spacer(Modifier.height(6.dp))
                    if (explaining) Row(verticalAlignment = Alignment.CenterVertically) {
                        CircularProgressIndicator(Modifier.size(20.dp)); Spacer(Modifier.width(8.dp))
                        Text("Llama is writing an explanation on this phone...", style = MaterialTheme.typography.bodySmall)
                    } else TextButton(onClick = onExplain, modifier = Modifier.heightIn(min = 48.dp)) { Text("Explain in plain words (on-device Llama)") }
                }
            }
            ExposeCard {
                SectionTitle("What to do")
                GuardText.actions(actionIds, fromAdbShell, actionText).forEachIndexed { i, t ->
                    Text("${i + 1}. $t", style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(top = 4.dp))
                }
            }
            if (onBlock != null) Button(onClick = onBlock, enabled = !isBlocked, modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) {
                Text(if (isBlocked) trf("{0} is blocked", domain) else trf("Block {0}", domain), fontWeight = FontWeight.Bold)
            }
            if (onAppSettings != null) OutlinedButton(onClick = onAppSettings, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                Text("Open the app's settings")
            }
            if (onDismiss != null) TextButton(onClick = onDismiss, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text("I know this app, dismiss") }
            note?.let { Text(it, style = MaterialTheme.typography.bodyMedium) }
            extra?.let { (label, run) -> Button(onClick = run, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) { Text(label) } }
            footnote?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
        }
    }
}

/** Simulation results: same detectors and policy, synthetic log, nothing saved. */
@Composable
fun GuardSimulationScreen(items: List<Pair<String, DnsResult>>, onOpen: (Int) -> Unit, onBack: () -> Unit) {
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).statusBarsPadding().padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onBack, modifier = Modifier.size(48.dp)) { Icon(ExposeIcons.Back, "Back") }
            Text("Demo, not real alerts", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold, modifier = Modifier.semantics { heading() })
        }
        Text("One hour of made-up lookups by ordinary apps, with a few planted problems, checked by the real Guard " +
            "detectors on this phone. Not real traffic; nothing is saved.", style = MaterialTheme.typography.bodyMedium)
        SectionTitle("${items.size} demo alerts")
        items.forEachIndexed { i, (app, r) ->
            val v = verdictOf(r.verdict)
            ExposeCard(Modifier.clickable { onOpen(i) }) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    VerdictDot(v, 32.dp); Spacer(Modifier.width(10.dp))
                    Column(Modifier.weight(1f)) {
                        Text(app, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                        Text(tr(v.label) + ": " + r.qname, style = MaterialTheme.typography.bodySmall, color = v.colors().fg)
                    }
                    Icon(ExposeIcons.Arrow, null)
                }
            }
        }
    }
}
