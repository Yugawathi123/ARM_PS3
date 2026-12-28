package yuga.app.guard

import android.content.ContentValues
import android.content.Context
import net.zetetic.database.sqlcipher.SQLiteDatabase
import org.json.JSONArray
import org.json.JSONObject
import yuga.app.Keys
import java.util.Calendar

/** One alert, grouped per app + domain (a repeat raises its count instead of adding a row). */
data class GuardAlert(
    val id: Long, val app: String, val label: String, val uid: Int?, val domain: String, val qname: String,
    val verdict: String, val ruleId: String, val signals: List<Pair<String, String>>, val signalLevels: List<String>,
    val headline: String, val actionIds: List<String>, val explanationStatus: String,
    val firstMs: Long, val lastMs: Long, val count: Int, val evidence: String,
)

/** A domain one app looked up today. verdict is null when nothing was wrong with it. */
data class DomainRow(val domain: String, val lookups: Int, val lastMs: Long, val verdict: String?)

/**
 * DNS Guard log (prompt: "encrypted DB, domains only, 30-day retention"). Same SQLCipher setup and Keystore-wrapped
 * passphrase as History. Stored: per app per day, each looked-up domain (eTLD+1) and a count; alerts (grouped per
 * app + domain, with the evidence JSON: names, signal facts, verdict); the user's blocked domains. Never stored: full
 * URLs (DNS has none), page content, IP traffic, or anything else from other apps.
 */
class DnsLogStore(private val ctx: Context, private val names: UnknownNames) {
    companion object {
        const val RETENTION_MS = 30L * 24 * 3600 * 1000
        private const val DB = "dnsguard.db"
        fun dayOf(ms: Long): Int = Calendar.getInstance().run {
            timeInMillis = ms; get(Calendar.YEAR) * 1000 + get(Calendar.DAY_OF_YEAR)
        }
    }

    private val db: SQLiteDatabase by lazy {
        System.loadLibrary("sqlcipher")
        val f = ctx.getDatabasePath(DB).apply { parentFile?.mkdirs() }
        SQLiteDatabase.openOrCreateDatabase(f, Keys.dbPassphrase(ctx), null, null, null).also {
            it.execSQL("""CREATE TABLE IF NOT EXISTS lookups (day INTEGER NOT NULL, app TEXT NOT NULL, label TEXT NOT NULL,
                domain TEXT NOT NULL, n INTEGER NOT NULL, last_ms INTEGER NOT NULL, PRIMARY KEY (day, app, domain))""")
            it.execSQL("""CREATE TABLE IF NOT EXISTS alerts (id INTEGER PRIMARY KEY AUTOINCREMENT, app TEXT NOT NULL,
                label TEXT NOT NULL, uid INTEGER, domain TEXT NOT NULL, qname TEXT NOT NULL, verdict TEXT NOT NULL,
                rule_id TEXT NOT NULL, signals TEXT NOT NULL, headline TEXT NOT NULL, action_ids TEXT NOT NULL,
                explanation_status TEXT NOT NULL, first_ms INTEGER NOT NULL, last_ms INTEGER NOT NULL,
                n INTEGER NOT NULL, evidence TEXT NOT NULL, dismissed INTEGER NOT NULL DEFAULT 0,
                UNIQUE (app, domain))""")
            it.execSQL("CREATE TABLE IF NOT EXISTS blocked (domain TEXT PRIMARY KEY, added_ms INTEGER NOT NULL)")
            purge(it)
        }
    }

    private fun purge(d: SQLiteDatabase) {
        val cut = System.currentTimeMillis() - RETENTION_MS
        d.delete("lookups", "last_ms < ?", arrayOf(cut.toString()))
        d.delete("alerts", "last_ms < ?", arrayOf(cut.toString()))
    }

    @Synchronized fun purgeNow() = purge(db)

    /** Counts are batched in memory by the service and flushed here every few seconds (fewer disk writes). */
    @Synchronized
    fun addLookups(batch: Map<Triple<Int, String, String>, Pair<Int, Long>>, labels: Map<String, String>) {
        if (batch.isEmpty()) return
        db.beginTransaction()
        try {
            for ((k, v) in batch) {
                val (day, app, domain) = k
                db.execSQL("""INSERT INTO lookups (day, app, label, domain, n, last_ms) VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT (day, app, domain) DO UPDATE SET n = n + excluded.n, last_ms = excluded.last_ms""",
                    arrayOf(day, app, labels[app] ?: app, domain, v.first, v.second))
            }
            db.setTransactionSuccessful()
        } finally { db.endTransaction() }
    }

    /** Insert or update the alert for this app + domain. Returns (row id, true if it is new or was dismissed before). */
    @Synchronized
    fun upsertAlert(app: String, label: String, uid: Int?, domain: String, qname: String, verdict: String, ruleId: String,
                    signals: JSONArray, headline: String, actionIds: List<String>, tMs: Long, evidence: String): Pair<Long, Boolean> {
        db.rawQuery("SELECT id, verdict, dismissed FROM alerts WHERE app = ? AND domain = ?", arrayOf(app, domain)).use { c ->
            if (c.moveToFirst()) {
                val id = c.getLong(0)
                val stronger = verdict == "HIGH_RISK" && c.getString(1) != "HIGH_RISK"
                val cv = ContentValues().apply {
                    put("last_ms", tMs); put("qname", qname)
                    if (stronger) {
                        put("verdict", verdict); put("rule_id", ruleId); put("signals", signals.toString()); put("headline", headline)
                        put("action_ids", JSONArray(actionIds).toString()); put("explanation_status", "template"); put("evidence", evidence)
                    }
                    if (stronger) put("dismissed", 0)
                }
                db.execSQL("UPDATE alerts SET n = n + 1 WHERE id = ?", arrayOf(id))
                db.update("alerts", cv, "id = ?", arrayOf(id.toString()))
                return id to stronger
            }
        }
        val id = db.insert("alerts", null, ContentValues().apply {
            put("app", app); put("label", label); if (uid != null) put("uid", uid) else putNull("uid"); put("domain", domain)
            put("qname", qname); put("verdict", verdict); put("rule_id", ruleId); put("signals", signals.toString())
            put("headline", headline); put("action_ids", JSONArray(actionIds).toString()); put("explanation_status", "template")
            put("first_ms", tMs); put("last_ms", tMs); put("n", 1); put("evidence", evidence)
        })
        purge(db)
        return id to true
    }

    @Synchronized
    fun updateExplanation(id: Long, headline: String, actionIds: List<String>, status: String) {
        db.update("alerts", ContentValues().apply {
            put("headline", headline); put("action_ids", JSONArray(actionIds).toString()); put("explanation_status", status)
        }, "id = ?", arrayOf(id.toString()))
    }

    @Synchronized fun dismiss(id: Long) { db.execSQL("UPDATE alerts SET dismissed = 1 WHERE id = ?", arrayOf(id)) }

    @Synchronized
    fun alerts(includeDismissed: Boolean = false): List<GuardAlert> {
        purge(db)
        val out = ArrayList<GuardAlert>()
        db.rawQuery("SELECT id, app, label, uid, domain, qname, verdict, rule_id, signals, headline, action_ids, " +
                "explanation_status, first_ms, last_ms, n, evidence FROM alerts" + (if (includeDismissed) "" else " WHERE dismissed = 0") +
                " ORDER BY last_ms DESC", null).use { c ->
            while (c.moveToNext()) {
                val sigs = JSONArray(c.getString(8)).let { a -> (0 until a.length()).map { a.getJSONObject(it) } }
                out.add(GuardAlert(c.getLong(0), c.getString(1), names.label(c.getString(1), c.getString(2)), if (c.isNull(3)) null else c.getInt(3),
                    c.getString(4), c.getString(5), c.getString(6), c.getString(7),
                    sigs.map { it.getString("id") to it.getString("fact") }, sigs.map { it.optString("level") },
                    c.getString(9), JSONArray(c.getString(10)).let { a -> (0 until a.length()).map { a.getString(it) } },
                    c.getString(11), c.getLong(12), c.getLong(13), c.getInt(14), c.getString(15)))
            }
        }
        return out
    }

    @Synchronized
    fun appsToday(nowMs: Long = System.currentTimeMillis()): List<AppDay> {
        val alerts = HashMap<String, Int>()
        db.rawQuery("SELECT app, COUNT(*) FROM alerts WHERE dismissed = 0 GROUP BY app", null).use { c ->
            while (c.moveToNext()) alerts[c.getString(0)] = c.getInt(1)
        }
        val rows = ArrayList<LookupRow>()
        db.rawQuery("SELECT app, label, domain, n FROM lookups WHERE day = ? ORDER BY app", arrayOf(dayOf(nowMs).toString())).use { c ->
            while (c.moveToNext()) rows.add(LookupRow(c.getString(0), names.label(c.getString(0), c.getString(1)), c.getString(2), c.getInt(3)))
        }
        return mergeApps(rows, alerts)
    }

    /** How many different sites were looked up today, over all apps. Read only. */
    @Synchronized
    fun sitesToday(nowMs: Long = System.currentTimeMillis()): Int =
        db.rawQuery("SELECT COUNT(DISTINCT domain) FROM lookups WHERE day = ?", arrayOf(dayOf(nowMs).toString()))
            .use { if (it.moveToFirst()) it.getInt(0) else 0 }

    /** Today's domains of one app (all its keys), warnings first, then newest first. A dismissed alert keeps its verdict. */
    @Synchronized
    fun domainsToday(apps: List<String>, nowMs: Long = System.currentTimeMillis()): List<DomainRow> {
        val out = ArrayList<DomainRow>()
        val marks = apps.joinToString(",") { "?" }
        db.rawQuery("SELECT l.domain, SUM(l.n), MAX(l.last_ms), MAX(a.verdict = 'HIGH_RISK'), MAX(a.verdict IS NOT NULL) FROM lookups l " +
                "LEFT JOIN alerts a ON a.app = l.app AND a.domain = l.domain WHERE l.day = ? AND l.app IN ($marks) " +
                "GROUP BY l.domain ORDER BY 5 DESC, 3 DESC LIMIT 200", (listOf(dayOf(nowMs).toString()) + apps).toTypedArray()).use { c ->
            while (c.moveToNext()) out.add(DomainRow(c.getString(0), c.getInt(1), c.getLong(2),
                if (c.getInt(4) != 1) null else if (c.getInt(3) == 1) "HIGH_RISK" else "SUSPICIOUS"))
        }
        return out
    }

    @Synchronized fun hasAlert(app: String, domain: String): Boolean =
        db.rawQuery("SELECT 1 FROM alerts WHERE app = ? AND domain = ?", arrayOf(app, domain)).use { it.moveToFirst() }

    @Synchronized fun block(domain: String) {
        db.insertWithOnConflict("blocked", null, ContentValues().apply { put("domain", domain); put("added_ms", System.currentTimeMillis()) },
            SQLiteDatabase.CONFLICT_REPLACE)
    }
    @Synchronized fun unblock(domain: String) { db.delete("blocked", "domain = ?", arrayOf(domain)) }
    @Synchronized fun blocked(): Set<String> {
        val out = HashSet<String>()
        db.rawQuery("SELECT domain FROM blocked", null).use { c -> while (c.moveToNext()) out.add(c.getString(0)) }
        return out
    }

    /** "Clear the Guard log": lookups and alerts (blocked domains are a setting and stay). */
    @Synchronized fun clear() { db.delete("lookups", null, null); db.delete("alerts", null, null) }

    fun signalsJson(sig: List<Triple<String, String, String>>) =
        JSONArray().apply { sig.forEach { (id, level, fact) -> put(JSONObject().put("id", id).put("level", level).put("fact", fact)) } }
}
