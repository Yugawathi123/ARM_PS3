package yuga.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp

/** What the Network tab shows for one checked capture (built from threat.net.NetReport by the activity). */
data class NetUiAlert(val device: String, val verdict: Verdict, val headline: String, val reasons: List<String>, val actions: List<String>)

data class NetUi(
    val fileName: String, val verdict: Verdict, val headline: String, val sub: String,
    val stats: List<Pair<String, String>>, val alerts: List<NetUiAlert>, val notes: List<String>, val details: List<String>,
)

/** Network verdict wording (the message wording says "scam"). */
fun netSub(v: Verdict) = when (v) {
    Verdict.High -> "Very likely an attack or an infected device"
    Verdict.Suspicious -> "Warning signs in this traffic"
    Verdict.Safe -> "No warning signs found. That is not a guarantee"
    Verdict.Inconclusive -> "A check could not finish"
    Verdict.Unsupported -> "Pick a .pcap or .pcapng capture file"
}

@Composable
fun NetworkScreen(checking: Boolean, result: NetUi?, onPick: () -> Unit, onDemo: () -> Unit, onNew: () -> Unit, onBack: () -> Unit = {}) {
    when {
        checking -> ScanningNet()
        result != null -> NetResult(result, onNew)
        else -> NetHome(onPick, onDemo, onBack)
    }
}

@Composable
private fun NetHome(onPick: () -> Unit, onDemo: () -> Unit, onBack: () -> Unit) {
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
        GradientHeader {
            Spacer(Modifier.statusBarsPadding())
            IconButton(onClick = onBack, modifier = Modifier.size(48.dp)) { Icon(ExposeIcons.Back, "Back to the Guard", tint = Color.White) }
            Text("Analyse a capture file", color = Color.White, style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.Bold,
                modifier = Modifier.semantics { heading() })
            Text("Find attacks and infected devices in a traffic capture", color = Color.White, style = MaterialTheme.typography.bodyMedium)
            Box(Modifier.fillMaxWidth().padding(vertical = 16.dp), contentAlignment = Alignment.Center) {
                Icon(ExposeIcons.Network, null, tint = Color.White, modifier = Modifier.size(96.dp))
            }
            Button(onClick = onPick, colors = ButtonDefaults.buttonColors(containerColor = Color.White, contentColor = Palette.GradStart),
                modifier = Modifier.fillMaxWidth().heightIn(min = 56.dp)) {
                Icon(ExposeIcons.Search, null, modifier = Modifier.size(20.dp))
                Spacer(Modifier.width(8.dp))
                Text("Choose a capture file", fontWeight = FontWeight.Bold, style = MaterialTheme.typography.titleMedium)
            }
            OutlinedButton(onClick = onDemo, modifier = Modifier.fillMaxWidth().padding(top = 8.dp).heightIn(min = 48.dp),
                colors = ButtonDefaults.outlinedButtonColors(contentColor = Color.White)) {
                Text("Try the demo capture")
            }
        }
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            ExposeCard {
                SectionTitle("What it finds")
                listOf("Port scans and network sweeps", "Password guessing on SSH, Remote Desktop, FTP and other logins",
                    "Floods (denial of service)", "Data hidden in DNS lookups, and malware looking for its server",
                    "A device calling home at a steady rhythm, or on known backdoor ports",
                    "Someone pretending to be your router (ARP spoofing)",
                    "Logins sent without encryption, and addresses on an offline blocklist",
                ).forEach { Bullet(it) }
            }
            ExposeCard {
                SectionTitle("Where captures come from")
                Text("A .pcap or .pcapng file from your router, Wireshark or tcpdump, or the alert clips saved by the " +
                    "Expose Sentinel on a Raspberry Pi (which watches the whole network live).", style = MaterialTheme.typography.bodyMedium)
                Spacer(Modifier.height(8.dp))
                Pill("Checked on this phone. Nothing is uploaded or kept.", ExposeIcons.Lock)
                Spacer(Modifier.height(8.dp))
                Text("The flow model here was trained on office-network traffic (CIC-IDS2017), not on phone traffic. " +
                    "It is used only for capture files, never for the Guard's live alerts.",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

@Composable
private fun Bullet(t: String, tint: Color = MaterialTheme.colorScheme.primary) {
    Row(Modifier.padding(vertical = 3.dp)) {
        Icon(ExposeIcons.Arrow, null, tint = tint, modifier = Modifier.size(16.dp).padding(top = 2.dp))
        Spacer(Modifier.width(8.dp))
        Text(t, style = MaterialTheme.typography.bodyLarge)
    }
}

@Composable
private fun ScanningNet() {
    Column(Modifier.fillMaxSize().statusBarsPadding().padding(24.dp), horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center) {
        RadarScan()
        Spacer(Modifier.height(16.dp))
        Text("Reading the capture and checking every connection...", style = MaterialTheme.typography.titleMedium)
    }
}

@Composable
private fun NetResult(r: NetUi, onNew: () -> Unit) {
    val c = r.verdict.colors()
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())) {
        Column(Modifier.fillMaxWidth().background(c.container, RoundedCornerShape(bottomStart = 32.dp, bottomEnd = 32.dp))
            .statusBarsPadding().padding(16.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                IconButton(onClick = onNew, modifier = Modifier.size(48.dp)) { Icon(ExposeIcons.Back, "Back", tint = c.fg) }
                Text(r.fileName, style = MaterialTheme.typography.titleMedium, color = c.fg, maxLines = 1,
                    modifier = Modifier.semantics { heading() })
            }
            if (r.verdict.band != null) RiskGauge(r.verdict, Modifier.padding(horizontal = 32.dp))
            Spacer(Modifier.height(8.dp))
            VerdictBadge(r.verdict, large = true)
            Text(r.sub, color = c.fg, style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(top = 6.dp))
        }
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            ExposeCard {
                Text(r.headline, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                Spacer(Modifier.height(10.dp))
                r.stats.chunked(2).forEach { row ->
                    Row(Modifier.fillMaxWidth().padding(vertical = 2.dp)) {
                        row.forEach { (k, v) ->
                            Column(Modifier.weight(1f)) {
                                Text(v, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                                Text(k, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                        }
                    }
                }
            }
            if (r.alerts.isNotEmpty()) SectionTitle(if (r.alerts.size == 1) "1 device needs attention" else "${r.alerts.size} devices need attention")
            r.alerts.forEach { a ->
                ExposeCard {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        VerdictDot(a.verdict, 32.dp)
                        Spacer(Modifier.width(10.dp))
                        Column(Modifier.weight(1f)) {
                            Text(a.device, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                            Text(a.verdict.label, style = MaterialTheme.typography.labelLarge, color = a.verdict.colors().fg)
                        }
                    }
                    Spacer(Modifier.height(8.dp))
                    a.reasons.forEach { Bullet(it, a.verdict.colors().fg) }
                    if (a.actions.isNotEmpty()) {
                        Spacer(Modifier.height(8.dp))
                        Text("What to do", style = MaterialTheme.typography.labelLarge, fontWeight = FontWeight.SemiBold)
                        a.actions.forEachIndexed { i, t -> Text("${i + 1}. $t", style = MaterialTheme.typography.bodyMedium, modifier = Modifier.padding(top = 4.dp)) }
                    }
                }
            }
            r.notes.forEach { n -> Text(n, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
            ExposeCard {
                SectionTitle("Details")
                r.details.forEach { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
            }
            Button(onClick = onNew, modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) { Text("Check another capture", fontWeight = FontWeight.Bold) }
        }
    }
}

@Preview(showBackground = true)
@Composable
private fun NetResultPreview() = YugaTheme(false, ThemeMode.Light, reduceMotion = true) {
    NetResult(NetUi("demo.pcap", Verdict.High, "High risk: this looks like an attack on your network.", netSub(Verdict.High),
        listOf("Packets" to "12,480", "Connections" to "3,102", "Devices" to "14", "Length" to "3 min"),
        listOf(NetUiAlert("192.168.1.66", Verdict.High, "", listOf("192.168.1.66 tried 296 different ports on 192.168.1.10 in 60 seconds."),
            listOf("Disconnect the device named in the alert from Wi-Fi until it has been checked."))),
        listOf(), listOf("Checked in 180 ms")), {})
}
