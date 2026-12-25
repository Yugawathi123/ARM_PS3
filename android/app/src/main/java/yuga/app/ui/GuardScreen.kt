package yuga.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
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
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import threat.dns.DnsResult
import yuga.app.guard.AppDay
import yuga.app.guard.AppUsage
import yuga.app.guard.DomainRow
import yuga.app.guard.GuardPhase
import yuga.app.guard.UsageRule
import yuga.app.guard.GuardAlert
import yuga.app.guard.GuardState
import java.text.DateFormat
import java.util.Date

fun verdictOf(code: String) = Verdict.entries.firstOrNull { it.code == code } ?: Verdict.Inconclusive

fun guardSub(v: Verdict) = when (v) {
    Verdict.High -> "Very likely malware or a phishing site"
    Verdict.Suspicious -> "Warning signs in what this app looked up"
    else -> v.sub
}

private fun mb(b: Long) = if (b >= 1_000_000_000) "%.1f GB".format(b / 1e9) else "%.0f MB".format(b / 1e6)
private fun time(ms: Long) = DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT).format(Date(ms))

/** Callbacks of the Guard screens (kept in one place so the screen signature stays readable). */
class GuardActions(
    val toggle: (Boolean) -> Unit, val openAlert: (GuardAlert) -> Unit, val simulate: () -> Unit, val capture: () -> Unit,
    val usageAccess: () -> Unit, val unblock: (String) -> Unit, val quiet: (Boolean) -> Unit, val clear: () -> Unit,
    val privateDnsSettings: () -> Unit, val openApp: (String) -> Unit,
)

@Composable
fun GuardHome(
    s: GuardState, wanted: Boolean, alerts: List<GuardAlert>, apps: List<AppDay>, usage: List<AppUsage>, usageAccess: Boolean,
    blocked: Set<String>, quiet: Boolean, simulating: Boolean, learnedDays: Int?, openedApp: String?, domains: List<DomainRow>,
    a: GuardActions,
) {
    val phase = GuardPhase.of(s.running, s.privateDns, learnedDays)
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
        GradientHeader {
            Spacer(Modifier.statusBarsPadding())
            Text("Network Guard", color = Color.White, style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold,
                modifier = Modifier.semantics { heading() })
            Text("Warns when an app on this phone looks up a dangerous site", color = Color.White, style = MaterialTheme.typography.bodyMedium)
            Spacer(Modifier.height(16.dp))
            Row(Modifier.fillMaxWidth().background(Color.White.copy(alpha = 0.15f), RoundedCornerShape(20.dp)).padding(16.dp),
                verticalAlignment = Alignment.CenterVertically) {
                Icon(if (s.running) ExposeIcons.ShieldCheck else ExposeIcons.Shield, null, tint = Color.White, modifier = Modifier.size(40.dp))
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Text(if (wanted && !s.running) "Starting..." else when (phase) {
                        GuardPhase.PROTECTING -> "Protecting"
                        GuardPhase.LEARNING -> "Learning"
                        GuardPhase.PAUSED -> "Paused"
                    }, color = Color.White, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                    Text(when {
                        !s.running -> "The Guard is off. Turn it on to check which sites your apps look up."
                        phase == GuardPhase.PAUSED -> "Private DNS is set to a server, so lookups do not pass the Guard."
                        phase == GuardPhase.LEARNING -> "Dangerous sites are already flagged. Learning your data use, day " +
                            "${(learnedDays ?: 0) + 1} of ${UsageRule.LEARNING_DAYS}."
                        else -> "${s.lookups} lookups checked since ${time(s.startedMs)}"
                    }, color = Color.White, style = MaterialTheme.typography.bodySmall)
                }
                Switch(checked = s.running || wanted, onCheckedChange = a.toggle)
            }
        }
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            s.error?.let { if (!s.running) Notice("The Guard stopped: $it") }
            s.privateDns?.let {
                ExposeCard {
                    SectionTitle("Private DNS is on")
                    Text("Android sends lookups encrypted straight to $it, so the Guard cannot see them. To use the Guard, set " +
                        "Private DNS to Automatic or Off.", style = MaterialTheme.typography.bodyMedium)
                    TextButton(onClick = a.privateDnsSettings) { Text("Open network settings") }
                }
            }

            s.dnsChange?.let {
                Text("Note, not an alert: ${it.replaceFirstChar { ch -> ch.uppercase() }}.", style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            SectionTitle(if (alerts.isEmpty()) "No alerts" else if (alerts.size == 1) "1 alert" else "${alerts.size} alerts")
            if (alerts.isEmpty()) Text(if (s.running) "Nothing dangerous so far. That is not a guarantee." else
                "Alerts appear here and as a notification (at most one per app per hour).",
                style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            alerts.forEach { al -> AlertRow(al) { a.openAlert(al) } }

            if (apps.isNotEmpty()) {
                SectionTitle("Apps today")
                Text("Tap an app to see the sites it looked up.", style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant)
                ExposeCard {
                    apps.take(15).forEach { ap ->
                        Row(Modifier.fillMaxWidth().clickable { a.openApp(ap.app) }.heightIn(min = 48.dp).padding(vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically) {
                            Column(Modifier.weight(1f)) {
                                Text(ap.label, style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.SemiBold)
                                Text("${ap.lookups} lookups, ${ap.domains} " + if (ap.domains == 1) "site" else "sites", style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                            if (ap.alerts > 0) Pill(if (ap.alerts == 1) "1 alert" else "${ap.alerts} alerts", ExposeIcons.Warning)
                        }
                        if (openedApp == ap.app) domains.forEach { DomainLine(it) }
                    }
                }
            }

            ExposeCard {
                SectionTitle("Data use per app")
                if (!usageAccess) {
                    Text("Optional: with Usage access, the Guard also shows how much data each app used today and marks " +
                        "apps that used much more than usual. Only byte counts are read.", style = MaterialTheme.typography.bodyMedium)
                    TextButton(onClick = a.usageAccess) { Text("Allow Usage access") }
                } else if (usage.isEmpty()) Text("No data use recorded today.", style = MaterialTheme.typography.bodyMedium)
                else usage.take(12).forEach { u ->
                    Row(Modifier.fillMaxWidth().padding(vertical = 3.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text(u.app.label, Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
                        if (u.unusual) { Pill("more than usual"); Spacer(Modifier.width(6.dp)) }
                        Text(mb(u.todayBytes), style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
                    }
                }
                if (usageAccess) Text("\"More than usual\" means over 50 MB and far above the app's usual day. It raises a " +
                    "Suspicious alert, only after ${UsageRule.LEARNING_DAYS} days of learning.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }

            if (blocked.isNotEmpty()) ExposeCard {
                SectionTitle("Blocked sites")
                blocked.sorted().forEach { d ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(d, Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
                        TextButton(onClick = { a.unblock(d) }) { Text("Unblock") }
                    }
                }
            }

            OutlinedButton(onClick = a.simulate, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp), enabled = !simulating) {
                Text(if (simulating) "Running the simulation..." else "Try a simulation (synthetic lookups, no real malware)")
            }

            ExposeCard {
                SectionTitle("What the Guard does and does not do")
                listOf("Sees only the names of sites apps look up (DNS), and which app asked. Never page content, messages or passwords.",
                    "No certificates installed, no encrypted traffic opened. All checks run on this phone; nothing is uploaded.",
                    "Log is encrypted on the phone, keeps site names only, and is deleted after 30 days.",
                    "Where your phone already encrypts lookups (Private DNS on Automatic), the Guard keeps them encrypted when the network's server supports it.",
                    "Apps that use their own encrypted DNS, or a Private DNS setting, are not seen. Some apps show as \"Unknown app\".",
                    "Finds known phishing sites, look-alikes of brands, machine-generated malware names and networks that redirect " +
                        "websites. A regular timer or a changed DNS server alone does not alert. It can miss new threats.",
                ).forEach { Line(it) }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Quiet hours (22:00-07:00, silent alerts)", Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
                    Switch(checked = quiet, onCheckedChange = a.quiet)
                }
                TextButton(onClick = a.clear) { Text("Clear the Guard log") }
            }

            ExposeCard(Modifier.clickable(onClick = a.capture)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(ExposeIcons.Search, null, modifier = Modifier.size(28.dp), tint = MaterialTheme.colorScheme.primary)
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text("Analyse a capture file", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                        Text("Check a .pcap from a router or computer. Its flow model was trained on office-network traffic " +
                            "(CIC-IDS2017), not phone traffic, and is never used for Guard alerts.",
                            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Icon(ExposeIcons.Arrow, null)
                }
            }
        }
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
    Column(Modifier.fillMaxWidth().padding(start = 12.dp, top = 4.dp, bottom = 4.dp)) {
        Text(d.domain, style = MaterialTheme.typography.bodyMedium)
        Text((v?.label ?: "Normal") + " - " + (if (d.lookups == 1) "1 lookup" else "${d.lookups} lookups") + ", last " + time(d.lastMs),
            style = MaterialTheme.typography.bodySmall, color = v?.colors()?.fg ?: MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun AlertRow(al: GuardAlert, onClick: () -> Unit) {
    val v = verdictOf(al.verdict)
    ExposeCard(Modifier.clickable(onClick = onClick)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            VerdictDot(v, 32.dp)
            Spacer(Modifier.width(10.dp))
            Column(Modifier.weight(1f)) {
                Text(al.label, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                Text("${v.label}: ${if (al.app == "network") al.domain else al.qname}", style = MaterialTheme.typography.bodySmall, color = v.colors().fg, maxLines = 2)
                Text(if (al.count > 1) "${al.count} times, last ${time(al.lastMs)}" else time(al.lastMs),
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            Icon(ExposeIcons.Arrow, null)
        }
    }
}

/** One alert: what happened, why (signal facts), what to do; "Why this alert" asks the on-device Llama. */
@Composable
fun GuardAlertScreen(
    title: String, domain: String, qname: String, verdict: String, facts: List<String>, headline: String, actionIds: List<String>,
    status: String, explaining: Boolean, isBlocked: Boolean, actionText: (String) -> String,
    onBack: () -> Unit, onExplain: (() -> Unit)?, onBlock: (() -> Unit)?, onAppSettings: (() -> Unit)?, onDismiss: (() -> Unit)?,
    footnote: String? = null, subtitle: String? = null,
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
            if (v.band != null) RiskGauge(v, Modifier.padding(horizontal = 32.dp))
            Spacer(Modifier.height(8.dp))
            VerdictBadge(v, large = true)
            Text(subtitle ?: guardSub(v), color = c.fg, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(top = 6.dp))
        }
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            ExposeCard {
                Text(headline, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                Spacer(Modifier.height(6.dp))
                Text(qname, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                if (status == "validated") Pill("Explained by the on-device Llama, checked against the facts", ExposeIcons.Lock)
                else Text(if (status.startsWith("rejected") || status == "timeout" || status == "error")
                        "Written by the fixed template: the Llama explanation did not pass the checks."
                    else "Written by the fixed template, not by Llama.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            ExposeCard {
                SectionTitle("Why this alert")
                facts.forEach { Line(it.replaceFirstChar { ch -> ch.uppercase() } + ".") }
                if (onExplain != null) {
                    Spacer(Modifier.height(6.dp))
                    if (explaining) Row(verticalAlignment = Alignment.CenterVertically) {
                        CircularProgressIndicator(Modifier.size(20.dp)); Spacer(Modifier.width(8.dp))
                        Text("Llama is writing an explanation on this phone...", style = MaterialTheme.typography.bodySmall)
                    } else TextButton(onClick = onExplain) { Text("Explain in plain words (on-device Llama)") }
                }
            }
            ExposeCard {
                SectionTitle("What to do")
                actionIds.forEachIndexed { i, id -> Text("${i + 1}. ${actionText(id)}", style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.padding(top = 4.dp)) }
            }
            if (onBlock != null) Button(onClick = onBlock, enabled = !isBlocked, modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) {
                Text(if (isBlocked) "$domain is blocked" else "Block $domain", fontWeight = FontWeight.Bold)
            }
            if (onAppSettings != null) OutlinedButton(onClick = onAppSettings, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                Text("Open the app's settings")
            }
            if (onDismiss != null) TextButton(onClick = onDismiss, modifier = Modifier.fillMaxWidth()) { Text("I know this app, dismiss") }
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
            Text("Simulation", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold, modifier = Modifier.semantics { heading() })
        }
        Text("One hour of made-up lookups by ordinary apps, with a few planted problems, checked by the real Guard " +
            "detectors on this phone. Not real traffic; nothing is saved.", style = MaterialTheme.typography.bodyMedium)
        SectionTitle("${items.size} alerts")
        items.forEachIndexed { i, (app, r) ->
            val v = verdictOf(r.verdict)
            ExposeCard(Modifier.clickable { onOpen(i) }) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    VerdictDot(v, 32.dp); Spacer(Modifier.width(10.dp))
                    Column(Modifier.weight(1f)) {
                        Text(app, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                        Text("${v.label}: ${r.qname}", style = MaterialTheme.typography.bodySmall, color = v.colors().fg)
                    }
                    Icon(ExposeIcons.Arrow, null)
                }
            }
        }
    }
}
