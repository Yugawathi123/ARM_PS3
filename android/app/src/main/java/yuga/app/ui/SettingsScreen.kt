package yuga.app.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.clickable
import androidx.compose.foundation.selection.selectable
import androidx.compose.material3.RadioButton
import androidx.compose.ui.platform.LocalContext
import android.app.Activity
import yuga.app.Lang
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
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.TextButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Slider
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import yuga.app.guard.AppUsage
import yuga.app.guard.UsageRule

data class SettingsState(
    val theme: ThemeMode, val highContrast: Boolean, val textScale: Float, val llama: Boolean, val saveHistory: Boolean,
    val llamaStatus: String, val versions: List<String>, val lastCheckMs: Double?,
)

class SettingsActions(
    val theme: (ThemeMode) -> Unit, val highContrast: (Boolean) -> Unit, val textScale: (Float) -> Unit,
    val llama: (Boolean) -> Unit, val saveHistory: (Boolean) -> Unit, val replayOnboarding: () -> Unit,
)

/** Network Guard controls, demo and advanced tools that live in Settings. */
class GuardSettings(
    val quiet: Boolean = true, val usage: List<AppUsage> = emptyList(), val usageAccess: Boolean = false,
    val blocked: Set<String> = emptySet(), val simulating: Boolean = false,
    val setQuiet: (Boolean) -> Unit = {}, val askUsageAccess: () -> Unit = {}, val unblock: (String) -> Unit = {},
    val clearLog: () -> Unit = {}, val demo: () -> Unit = {}, val capture: () -> Unit = {},
)

@Composable
fun SettingsScreen(s: SettingsState, a: SettingsActions, g: GuardSettings = GuardSettings(), sms: SmsSettings = SmsSettings()) {
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
        GradientHeader {
            Spacer(Modifier.statusBarsPadding())
            Text("Settings", color = Color.White, style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold,
                modifier = Modifier.semantics { heading() })
        }
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
            PrivacyCard()

            LanguageCard()

            ExposeCard {
                SectionTitle("Look")
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(ExposeIcons.Moon, null, tint = MaterialTheme.colorScheme.primary); Spacer(Modifier.width(10.dp))
                    Text("Theme", style = MaterialTheme.typography.bodyLarge)
                }
                Spacer(Modifier.height(8.dp))
                SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
                    ThemeMode.entries.forEachIndexed { i, m ->
                        SegmentedButton(s.theme == m, { a.theme(m) }, SegmentedButtonDefaults.itemShape(i, ThemeMode.entries.size),
                            Modifier.heightIn(min = 48.dp)) { Text(m.name) }
                    }
                }
                HorizontalDivider(Modifier.padding(vertical = 12.dp))
                Toggle(ExposeIcons.Contrast, "High-contrast mode", "Black background, white text, bold verdict colours", s.highContrast, a.highContrast)
                HorizontalDivider(Modifier.padding(vertical = 12.dp))
                TextSize(s.textScale, a.textScale)
            }

            ExposeCard {
                SectionTitle("Checks")
                if (!englishUi()) Text("Llama writes English only, so in this language the fixed wording is used.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                else Toggle(ExposeIcons.Sparkle, "On-device AI explanation",
                    "Llama 3.2 1B writes the headline for warnings; Expose checks it and falls back to fixed wording", s.llama, a.llama)
                if (englishUi()) Text(s.llamaStatus, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(start = 36.dp, bottom = 8.dp))
                HorizontalDivider(Modifier.padding(vertical = 8.dp))
                Toggle(ExposeIcons.Clock, "Save checks in History", "Encrypted, codes hidden, deleted after 30 days", s.saveHistory, a.saveHistory)
            }

            SmsCard(sms)

            NetworkGuardCard(g)

            ExposeCard {
                SectionTitle("Demo")
                Text("Demo, not real alerts. Made-up site names are run through the Guard's checks; no malware, nothing saved.",
                    style = MaterialTheme.typography.bodyMedium)
                OutlinedButton(onClick = g.demo, enabled = !g.simulating, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                    Text(if (g.simulating) "Running the demo..." else "Try a simulation")
                }
            }

            if (englishUi()) ExposeCard {      // the capture check is English only
                SectionTitle("Advanced tools")
                Row(Modifier.fillMaxWidth().heightIn(min = 56.dp).clickable(onClick = g.capture), verticalAlignment = Alignment.CenterVertically) {
                    Icon(ExposeIcons.Search, null, tint = MaterialTheme.colorScheme.primary); Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text("Analyse a capture file", style = MaterialTheme.typography.bodyLarge)
                        Text("Check a .pcap from a router or computer. Its model learned from office-network traffic " +
                            "(CIC-IDS2017), not phone traffic, and is never used for Guard warnings.",
                            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    Icon(ExposeIcons.Arrow, null)
                }
            }

            DeleteAllCard(sms.deleteAll)

            if (englishUi()) Versions(s.versions + listOfNotNull(s.lastCheckMs?.let { "Last check took $it ms" }))

            Text("Show the welcome screens again", color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.labelLarge,
                modifier = Modifier.heightIn(min = 48.dp).clickable(onClick = a.replayOnboarding).padding(vertical = 14.dp))
        }
    }
}

private fun mb(b: Long) = if (b >= 1_000_000_000) "%.1f GB".format(b / 1e9) else "%.0f MB".format(b / 1e6)

@Composable
private fun NetworkGuardCard(g: GuardSettings) {
    var confirm by rememberSaveable { mutableStateOf(false) }
    ExposeCard {
        SectionTitle("Network Guard")
        Toggle(ExposeIcons.Moon, "Quiet hours", "Warnings are silent from 22:00 to 07:00", g.quiet, g.setQuiet)
        HorizontalDivider(Modifier.padding(vertical = 8.dp))
        Text("Data use per app today", style = MaterialTheme.typography.bodyLarge)
        if (!g.usageAccess) {
            Text("Optional. With Usage access the Guard shows how much data each app used and marks unusual use. Only byte " +
                "counts are read.", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            TextButton(onClick = g.askUsageAccess, modifier = Modifier.heightIn(min = 48.dp)) { Text("Allow Usage access") }
        } else {
            if (g.usage.isEmpty()) Text("No data use recorded today.", style = MaterialTheme.typography.bodySmall)
            g.usage.take(12).forEach { u ->
                Column(Modifier.fillMaxWidth().padding(vertical = 3.dp)) {
                    Text("${u.app.label}: ${mb(u.todayBytes)}", style = MaterialTheme.typography.bodyMedium)
                    if (u.unusual) Pill("More than usual", ExposeIcons.Warning)
                }
            }
            Text("\"More than usual\" means over 50 MB and far above the app's usual day. It warns only after " +
                "${UsageRule.LEARNING_DAYS} days of learning.", style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        if (g.blocked.isNotEmpty()) {
            HorizontalDivider(Modifier.padding(vertical = 8.dp))
            Text("Blocked sites", style = MaterialTheme.typography.bodyLarge)
            g.blocked.sorted().forEach { d ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(d, Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
                    TextButton(onClick = { g.unblock(d) }, modifier = Modifier.heightIn(min = 48.dp)) { Text("Unblock") }
                }
            }
        }
        HorizontalDivider(Modifier.padding(vertical = 8.dp))
        TextButton(onClick = { confirm = true }, modifier = Modifier.heightIn(min = 48.dp)) { Text("Clear the Guard log") }
    }
    if (confirm) AlertDialog(onDismissRequest = { confirm = false },
        title = { Text("Clear the Guard log?") },
        text = { Text("This deletes all saved warnings and app activity. It cannot be undone.") },
        confirmButton = { TextButton(onClick = { confirm = false; g.clearLog() }, modifier = Modifier.heightIn(min = 48.dp)) { Text("Clear") } },
        dismissButton = { TextButton(onClick = { confirm = false }, modifier = Modifier.heightIn(min = 48.dp)) { Text("Keep") } })
}

/** System default, English, Hindi, Tamil: each name is written in its own language. */
@Composable
private fun LanguageCard() {
    val ctx = LocalContext.current
    val current = Lang.current(ctx)
    ExposeCard {
        SectionTitle("Language")
        Lang.choices.forEach { (tag, name) ->
            Row(Modifier.fillMaxWidth().heightIn(min = 48.dp).selectable(current == tag, role = Role.RadioButton) {
                (ctx as? Activity)?.let { Lang.set(it, tag) }
            }, verticalAlignment = Alignment.CenterVertically) {
                RadioButton(selected = current == tag, onClick = null)
                Spacer(Modifier.width(12.dp))
                Text(name, style = MaterialTheme.typography.bodyLarge)
            }
        }
    }
}

class SmsSettings(val auto: Boolean = false, val toggle: (Boolean) -> Unit = {}, val deleteAll: () -> Unit = {})

/** Off by default; the reason is shown before Android asks for the permission. */
@Composable
private fun SmsCard(s: SmsSettings) {
    var explain by rememberSaveable { mutableStateOf(false) }
    ExposeCard {
        SectionTitle("SMS")
        Toggle(ExposeIcons.Message, "Check new SMS automatically", "Warns you about scam messages as they arrive", s.auto,
            { on -> if (on) explain = true else s.toggle(false) })
    }
    if (explain) AlertDialog(onDismissRequest = { explain = false },
        title = { Text("Check new SMS automatically?") },
        text = { Text("Android will ask to let Expose receive new SMS. Each new message is checked on this phone and is not " +
            "saved. Expose cannot read your old messages, and nothing is sent anywhere. If a message is dangerous, only the " +
            "website name and the reason are kept for 30 days.") },
        confirmButton = { TextButton(onClick = { explain = false; s.toggle(true) }, modifier = Modifier.heightIn(min = 48.dp)) { Text("Continue") } },
        dismissButton = { TextButton(onClick = { explain = false }, modifier = Modifier.heightIn(min = 48.dp)) { Text("Not now") } })
}

@Composable
private fun DeleteAllCard(delete: () -> Unit) {
    var confirm by rememberSaveable { mutableStateOf(false) }
    ExposeCard {
        TextButton(onClick = { confirm = true }, modifier = Modifier.heightIn(min = 48.dp)) { Text("Delete all my data") }
    }
    if (confirm) AlertDialog(onDismissRequest = { confirm = false },
        title = { Text("Delete all my data?") },
        text = { Text("History, warnings, the Guard log, blocked sites and your settings are deleted. This cannot be undone.") },
        confirmButton = { TextButton(onClick = { confirm = false; delete() }, modifier = Modifier.heightIn(min = 48.dp)) { Text("Delete") } },
        dismissButton = { TextButton(onClick = { confirm = false }, modifier = Modifier.heightIn(min = 48.dp)) { Text("Cancel") } })
}

@Composable
private fun PrivacyCard() {
    var open by rememberSaveable { mutableStateOf(false) }
    val x = LocalExpose.current
    ExposeCard(Modifier.clickable { open = !open }, container = x.safe.container) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(ExposeIcons.Lock, null, tint = x.safe.fg, modifier = Modifier.size(28.dp))
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text("Nothing leaves your phone", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold, color = x.safe.fg)
                Text(if (open) "Tap to close" else "Tap to see what Expose can and cannot do",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurface)
            }
        }
        AnimatedVisibility(open) {
            Column(Modifier.padding(top = 10.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                listOf(
                    "Nothing you check is uploaded. The internet permission is used only by the Network Guard, to pass your apps' DNS lookups on to your network's DNS server.",
                    "No notification or contacts access. Expose reads SMS only if you turn on Check new SMS automatically: only new messages, checked on this phone. It cannot read your old messages.",
                    "Network Guard (off until you turn it on) sees the site names your apps look up, and passes those lookups to your network's DNS server, encrypted where your phone already encrypts them.",
                    "It also reads the name of the app that made each lookup. It does not list or check your installed apps.",
                    "Usage access is optional: Expose reads only how much data each app used, to notice unusual use.",
                    "The Guard log (app names and site names) is encrypted on this phone and deleted after 30 days.",
                    "Links are never opened to check them.",
                    "The AI model runs on this phone; your text is never sent to a server.",
                    "History is encrypted on this phone, codes and numbers hidden, deleted after 30 days. You can turn it off.",
                ).forEach {
                    Row { Icon(ExposeIcons.Check, null, tint = x.safe.fg, modifier = Modifier.size(18.dp)); Spacer(Modifier.width(8.dp))
                        Text(it, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurface) }
                }
            }
        }
    }
}

@Composable
private fun Toggle(icon: ImageVector, title: String, sub: String, on: Boolean, set: (Boolean) -> Unit) {
    Row(verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier.fillMaxWidth().heightIn(min = 56.dp).clickable { set(!on) }
            .semantics(mergeDescendants = true) { role = Role.Switch; stateDescription = if (on) "On" else "Off" }) {
        Icon(icon, null, tint = MaterialTheme.colorScheme.primary)
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(title, style = MaterialTheme.typography.bodyLarge)
            Text(sub, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Switch(checked = on, onCheckedChange = null)
    }
}

private val SIZES = listOf(0.85f, 1f, 1.15f, 1.3f)
private val SIZE_NAMES = listOf("Small", "Default", "Large", "Largest")

/** The slider changes a live preview; the app's text size changes when the finger is lifted. */
@Composable
private fun TextSize(current: Float, set: (Float) -> Unit) {
    var i by rememberSaveable { mutableFloatStateOf(SIZES.indexOfFirst { it >= current - 0.01f }.coerceAtLeast(0).toFloat()) }
    val idx = i.toInt().coerceIn(0, SIZES.lastIndex)
    Row(verticalAlignment = Alignment.CenterVertically) {
        Icon(ExposeIcons.TextSize, null, tint = MaterialTheme.colorScheme.primary); Spacer(Modifier.width(10.dp))
        Text(trf("Text size: {0}", SIZE_NAMES[idx]), style = MaterialTheme.typography.bodyLarge)
    }
    Slider(i, { i = it }, valueRange = 0f..SIZES.lastIndex.toFloat(), steps = SIZES.size - 2,
        onValueChangeFinished = { set(SIZES[i.toInt()]) },
        modifier = Modifier.semantics { contentDescription = "Text size"; stateDescription = SIZE_NAMES[idx] })
    Surface(color = MaterialTheme.colorScheme.surfaceVariant, shape = RoundedCornerShape(16.dp)) {
        Column(Modifier.fillMaxWidth().padding(12.dp)) {
            Text("Preview", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            val k = SIZES[idx] / current.coerceAtLeast(0.5f)            // the app's size is already applied: show the change
            Text("Your SBI KYC has expired. Update now or your account will be blocked.",
                fontSize = (16 * k).sp, lineHeight = (22 * k).sp)
        }
    }
}

@Composable
private fun Versions(lines: List<String>) {
    var open by rememberSaveable { mutableStateOf(false) }
    val rot by animateFloatAsState(if (open) 180f else 0f, motion(250), label = "rot")
    ExposeCard {
        Row(Modifier.fillMaxWidth().heightIn(min = 48.dp).clickable { open = !open }, verticalAlignment = Alignment.CenterVertically) {
            Icon(ExposeIcons.Info, null, tint = MaterialTheme.colorScheme.primary); Spacer(Modifier.width(10.dp))
            Text("Model and rules versions", style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
            Icon(ExposeIcons.ChevronDown, if (open) "Hide versions" else "Show versions", Modifier.rotate(rot))
        }
        AnimatedVisibility(open) {
            Column(Modifier.padding(top = 8.dp)) {
                lines.forEach { Text(it, style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace)) }
            }
        }
    }
}

private val previewState = SettingsState(ThemeMode.System, false, 1f, true, true,
    "llama3_2_1b_spinquant.pte (1083 MB). Loads on first use.", listOf("App yuga.app 1.0 (1)", "rules: 2.3.0", "policy: 2.0.0"), 15.8)
private val noop = SettingsActions({}, {}, {}, {}, {}, {})

@Preview(name = "Settings dark", heightDp = 1300)
@Composable
private fun SettingsDark() = YugaTheme(false, ThemeMode.Dark, reduceMotion = true) {
    Surface(color = MaterialTheme.colorScheme.background) { SettingsScreen(previewState, noop) }
}

@Preview(name = "Settings high contrast", heightDp = 1300)
@Composable
private fun SettingsHc() = YugaTheme(true, reduceMotion = true) {
    Surface(color = MaterialTheme.colorScheme.background) { SettingsScreen(previewState.copy(highContrast = true), noop) }
}
