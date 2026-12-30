package yuga.app.sms

import android.content.ContentValues
import android.content.Context
import net.zetetic.database.sqlcipher.SQLiteDatabase
import yuga.app.Keys

/** What is remembered about a warned message: the site name, why (a signal ID) and when. Never the message or sender. */
data class Flagged(val domain: String, val reason: String, val fact: String, val verdict: String, val createdMs: Long)

/** Encrypted like History; entries are deleted after 30 days. */
class FlaggedStore(private val ctx: Context) {
    companion object {
        const val RETENTION_MS = 30L * 24 * 3600 * 1000
        private const val DB = "flagged.db"
    }

    private val db: SQLiteDatabase by lazy {
        System.loadLibrary("sqlcipher")
        val f = ctx.getDatabasePath(DB).apply { parentFile?.mkdirs() }
        SQLiteDatabase.openOrCreateDatabase(f, Keys.dbPassphrase(ctx), null, null, null).also {
            it.execSQL("CREATE TABLE IF NOT EXISTS flagged (domain TEXT PRIMARY KEY, reason TEXT NOT NULL, fact TEXT NOT NULL, " +
                "verdict TEXT NOT NULL, created_ms INTEGER NOT NULL, alerted INTEGER NOT NULL DEFAULT 0)")
        }
    }

    private fun purge(now: Long) = db.delete("flagged", "created_ms < ?", arrayOf((now - RETENTION_MS).toString()))

    /** A new warning for a known domain replaces it, so Guard may warn once more. */
    @Synchronized
    fun add(f: Flagged) {
        db.insertWithOnConflict("flagged", null, ContentValues().apply {
            put("domain", f.domain); put("reason", f.reason); put("fact", f.fact); put("verdict", f.verdict)
            put("created_ms", f.createdMs); put("alerted", 0)
        }, SQLiteDatabase.CONFLICT_REPLACE)
        purge(f.createdMs)
    }

    /** The entry for [domain] the first time it is contacted; null if unknown, expired or already warned about. */
    @Synchronized
    fun claim(domain: String, now: Long = System.currentTimeMillis()): Flagged? {
        purge(now)
        val f = db.rawQuery("SELECT domain, reason, fact, verdict, created_ms FROM flagged WHERE domain = ? AND alerted = 0",
            arrayOf(domain)).use { c -> if (c.moveToFirst()) Flagged(c.getString(0), c.getString(1), c.getString(2), c.getString(3), c.getLong(4)) else null }
        if (f != null) db.execSQL("UPDATE flagged SET alerted = 1 WHERE domain = ?", arrayOf(domain))
        return f
    }

    @Synchronized
    fun all(now: Long = System.currentTimeMillis()): List<Flagged> {
        purge(now)
        val out = ArrayList<Flagged>()
        db.rawQuery("SELECT domain, reason, fact, verdict, created_ms FROM flagged", null).use { c ->
            while (c.moveToNext()) out.add(Flagged(c.getString(0), c.getString(1), c.getString(2), c.getString(3), c.getLong(4)))
        }
        return out
    }

    @Synchronized fun clear() { db.delete("flagged", null, null) }
}
