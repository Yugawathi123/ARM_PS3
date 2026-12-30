package yuga.app.guard

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import org.json.JSONArray
import org.json.JSONObject
import threat.dns.DnsEvent
import threat.dns.DnsGuard
import threat.dns.DnsGuardConfig
import threat.dns.DnsResult
import threat.v2.CharModelV2
import yuga.app.AppContainer
import yuga.app.PteScorer
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/** What the Network tab shows about the Guard. */
data class GuardState(
    val running: Boolean = false, val startedMs: Long = 0, val lookups: Int = 0, val alertsNew: Int = 0,
    val privateDns: String? = null, val resolver: String? = null, val network: String? = null,
    val error: String? = null, val changes: Long = 0,
    /** Last DNS server change seen with nothing else wrong: logged and shown as a note, never an alert. */
    val dnsChange: String? = null,
)

/** App identity for one lookup: package (the grouping key) and the label people know it by. */
data class AppId(val pkg: String, val label: String)

/**
 * Detection side of the DNS Guard (the VPN service only moves packets). Runs on one thread, after the reply has gone
 * back to the app, so detection never delays a lookup. Keeps the DnsGuard per-app state for as long as the Guard runs.
 */
class GuardRuntime(private val ctx: Context, private val c: AppContainer) {
    companion object {
        val NETWORK = AppId("network", "This network")
        const val LINKED_KEY = "message link: "
        const val LINKED_HEADLINE = "Be careful: an app contacted a site from a message you were warned about."
        const val USAGE_KEY = "unusual data use"
        val NETWORK_PROBLEM = mapOf("dns.open_wifi" to "Wi-Fi without a password", "dns.resolver_changed" to "DNS server changed",
            "dns.hijack" to "websites redirected")
    }

    val cfgText: String by lazy { c.assetText("dns_guard.json") }
    val cfg: DnsGuardConfig by lazy { DnsGuardConfig(cfgText) }
    private val unknown = ctx.getSharedPreferences("unknown_apps", Context.MODE_PRIVATE).let { p ->
        UnknownNames({ p.getInt(it, 0) }, { p.all.size }, { k, n -> p.edit().putInt(k, n).commit() })
    }
    val store: DnsLogStore by lazy { DnsLogStore(ctx, unknown) }
    val notifier by lazy { GuardNotifier(ctx) }
    private val debuggable = (ctx.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0

    private val dgaModel: CharModelV2? by lazy {
        runCatching { CharModelV2(c.assetText("dga_v1.json"), PteScorer(c.modelFile("dga_v1.pte").absolutePath), null) }.getOrNull()
    }
    private val dgaThresholds: Pair<Double, Double> by lazy {
        JSONObject(c.assetText("dga_v1.json")).getJSONObject("thresholds").let { it.getDouble("flag") to it.getDouble("high") }
    }

    /** The debug build's safe test name: its warning is labelled as a test on screen. */
    fun isTestName(q: String) = q.lowercase() in cfg.debugTestDomains

    /** A fresh guard (no history). The debug build also knows guard-test.yuga.invalid, for the on-phone test. */
    fun newGuard(): DnsGuard = DnsGuard(cfg, c.assets, c.explainDns, c.assetText("llm_config_dns.json"),
        dgaModel?.let { m -> { d: String -> m.score(d).score } }, dgaThresholds.first, dgaThresholds.second,
        if (debuggable) cfg.debugTestDomains else emptyList())

    private var guard: DnsGuard? = null
    private val exec = Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "dns-guard").apply { isDaemon = true } }
    private val batch = HashMap<Triple<Int, String, String>, Pair<Int, Long>>()
    private val labels = HashMap<String, String>()

    private val _state = MutableStateFlow(GuardState())
    val state: StateFlow<GuardState> = _state
    private fun update(f: (GuardState) -> GuardState) { _state.value = f(_state.value).let { it.copy(changes = it.changes + 1) } }

    @Volatile var blocked: Set<String> = emptySet(); private set
    fun refreshBlocked() = exec.execute { blocked = runCatching { store.blocked() }.getOrDefault(emptySet()) }
    fun isBlocked(q: String) = blocked.isNotEmpty() && blocked.any { q == it || q.endsWith(".$it") }

    private var flushTask: java.util.concurrent.ScheduledFuture<*>? = null
    private var usageTask: java.util.concurrent.ScheduledFuture<*>? = null

    fun started() = exec.execute {
        guard = newGuard()
        blocked = runCatching { store.blocked() }.getOrDefault(emptySet())
        update { GuardState(running = true, startedMs = System.currentTimeMillis(), changes = it.changes) }
        flushTask = exec.scheduleWithFixedDelay({ flush() }, 5, 5, TimeUnit.SECONDS)
        usageTask = exec.scheduleWithFixedDelay({ runCatching { checkUsage() } }, 1, 15, TimeUnit.MINUTES)
    }

    fun stopped(error: String? = null) = exec.execute {
        flushTask?.cancel(false); usageTask?.cancel(false); flush(); guard = null
        update { it.copy(running = false, error = error) }
    }

    fun network(label: String?, resolver: String?, privateDns: String?) =
        update { it.copy(network = label, resolver = resolver, privateDns = privateDns) }

    /** Called by the VPN service for every lookup, after the answer was sent. */
    fun onLookup(e: DnsEvent, app: AppId) = exec.execute {
        val g = guard ?: return@execute
        val r = runCatching { g.process(e) }.getOrNull() ?: return@execute
        labels[app.pkg] = app.label
        if (!r.skipped && r.domain.isNotEmpty()) {
            val k = Triple(DnsLogStore.dayOf(e.tMs), app.pkg, r.domain)
            batch[k] = batch[k]?.let { it.first + 1 to e.tMs } ?: (1 to e.tMs)
        }
        var newAlert = false
        r.signals.firstOrNull { it.id == "dns.resolver_changed" }?.let { s ->
            android.util.Log.i("YUGA_GUARD", "logged: ${s.fact}")
            if (!r.show) update { it.copy(dnsChange = s.fact) }
        }
        // A problem with the network itself (open Wi-Fi, DNS server changed, sites redirected) is filed under
        // "This network", not under whichever app happened to make the lookup.
        val netOnly = r.counted.isNotEmpty() && r.counted.all { it in g.networkLevel }
        val who = if (netOnly) NETWORK else app
        val key = if (netOnly) NETWORK_PROBLEM[r.counted.first()] ?: r.counted.first() else r.domain.ifEmpty { r.qname }
        val linked = r.domain.isNotEmpty() && runCatching { linkedToMessage(e, app, r.domain) }.getOrDefault(false)
        if (linked) newAlert = true
        if (r.show) runCatching {
            val (id, isNew) = store.upsertAlert(who.pkg, who.label, if (netOnly) null else e.uid, key, r.qname, r.verdict,
                r.ruleId, signalsJson(r), r.template.headline, r.template.actionIds, e.tMs, evidenceJson(r).toString())
            if (isNew) { newAlert = true; if (!linked) notifier.alert(id, who, r.verdict, r.template.headline, r.qname) }
        }
        update { it.copy(lookups = it.lookups + 1, alertsNew = it.alertsNew + if (newAlert) 1 else 0) }
    }

    /**
     * A site a warned message named is now being contacted: one alert, once. This adds to Guard's own detection and
     * changes none of it. "Contacted" only: a lookup does not show that a person opened anything.
     */
    fun linkedToMessage(e: DnsEvent, app: AppId, domain: String): Boolean {
        val f = c.flagged.claim(domain) ?: return false
        val fact = "${app.label} contacted $domain, which a message warned about: ${f.fact}"
        val (id, _) = store.upsertAlert(app.pkg, app.label, e.uid, "$LINKED_KEY$domain", domain, f.verdict, "sms.linked",
            JSONArray().put(JSONObject().put("id", "sms.linked").put("level", "medium").put("fact", fact)),
            LINKED_HEADLINE, listOf("block_domain", "dont_enter_details", "report_1930"), e.tMs, "{}")
        notifier.alert(id, AppId("sms:$domain", app.label), f.verdict, LINKED_HEADLINE, fact)
        return true
    }

    /**
     * Unusual data use (after 7 days of learning): one medium signal, so SUSPICIOUS at most, by the same policy row as a
     * single DNS signal. One alert per app per day. Apps only, not the system or Expose itself.
     */
    private fun checkUsage() {
        val day = java.text.SimpleDateFormat("d MMM", java.util.Locale.US).format(java.util.Date())
        val key = "$USAGE_KEY, $day"
        val verdict = cfg.rows.getValue("one_medium").getString("verdict")
        for (u in c.usage.today()) {
            if (!u.unusual || u.uid < 10000 || u.uid == android.os.Process.myUid() || store.hasAlert(u.app.pkg, key)) continue
            val fact = "${u.app.label} used ${u.todayBytes / 1_000_000} MB today; on a usual day it uses about ${u.usualBytes / 1_000_000} MB"
            val headline = "Be careful: an app used much more data than usual."
            val (id, isNew) = store.upsertAlert(u.app.pkg, u.app.label, u.uid, key, key, verdict, "dns.one_medium",
                JSONArray().put(JSONObject().put("id", "usage.unusual").put("level", "medium").put("fact", fact)),
                headline, listOf("app_settings", "keep_guard_on"), System.currentTimeMillis(), "{}")
            if (isNew) {
                notifier.alert(id, u.app, verdict, headline, fact)
                update { it.copy(alertsNew = it.alertsNew + 1) }
            }
        }
    }

    private fun flush() {
        if (batch.isEmpty()) return
        runCatching { store.addLookups(HashMap(batch), HashMap(labels)) }
        batch.clear()
    }

    fun signalsJson(r: DnsResult) = JSONArray().apply {
        r.signals.forEach { put(JSONObject().put("id", it.id).put("level", it.level).put("fact", it.fact)) }
    }

    /** The evidence kept with an alert: what the Llama explanation and "Why this alert" need. Names only. */
    fun evidenceJson(r: DnsResult): JSONObject = JSONObject()
        .put("schema_version", cfg.schemaVersion).put("threat_class", "phone_dns").put("input_type", "dns_event")
        .put("network", JSONObject().put("app", r.app).put("qname", r.qname).put("domain", r.domain).put("qtype", r.event.qtype))
        .put("signals", JSONArray().apply {
            r.signals.forEach { s -> put(JSONObject().put("id", s.id).put("fact", s.fact).apply {
                if (s.severity != null) put("severity", s.severity); if (s.band != null) put("band", s.band)
                if (s.score != null) put("calibrated_score", s.score) }) }
        })
        .put("policy", JSONObject().put("version", r.policyVersion).put("verdict", r.verdict).put("rule_id", r.ruleId)
            .put("counted", JSONArray(r.counted)))

    // ---- Simulation: the bundled synthetic log through a fresh guard. Never saved, never notified.
    class SimAlert(val app: String, val result: DnsResult)

    fun simulate(): List<SimAlert> {
        val o = JSONObject(c.assetText("dns_replay.json"))
        val ev = o.getJSONArray("events")
        val labels = o.optJSONObject("labels")
        val g = newGuard()
        val now = System.currentTimeMillis() - 3_600_000
        val out = ArrayList<SimAlert>()
        for (i in 0 until ev.length()) {
            val raw = DnsEvent.fromJson(ev.getJSONObject(i))
            val e = raw.copy(tMs = raw.tMs + now, app = labels?.optString(raw.app, raw.app) ?: raw.app)
            val r = g.process(e)
            if (r.show) out.add(SimAlert(e.app, r))
        }
        return out
    }

    // ---- app names
    private val names = HashMap<Int, AppId>()

    fun appFor(uid: Int?): AppId {
        if (uid == null || uid < 0) return AppId("unknown", UNKNOWN_APP)
        synchronized(names) { names[uid]?.let { return it } }
        val id = cfg.systemUids[uid]?.let { AppId("uid:$uid", it) } ?: run {
            val pm = ctx.packageManager
            val pkgs = runCatching { pm.getPackagesForUid(uid) }.getOrNull()
            if (pkgs.isNullOrEmpty()) AppId("uid:$uid", if (uid < 10000) "Android system" else UNKNOWN_APP)
            else {
                val p = pkgs.sorted().first()
                val label = runCatching { pm.getApplicationLabel(pm.getApplicationInfo(p, PackageManager.GET_META_DATA)).toString() }.getOrDefault(p)
                AppId(p, if (pkgs.size > 1) "$label (+${pkgs.size - 1} more)" else label)
            }
        }
        val named = AppId(id.pkg, unknown.label(id.pkg, id.label))
        synchronized(names) { names[uid] = named }
        return named
    }
}
