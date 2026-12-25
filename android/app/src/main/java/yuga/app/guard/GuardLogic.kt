package yuga.app.guard

/** Pure rules of the Guard that need no Android, so the JVM tests can cover them. */
object UsageRule {
    const val LEARNING_DAYS = 7
    const val MIN_BYTES = 50L * 1024 * 1024
    private const val FACTOR = 3.0
    private const val MADS = 5.0

    private fun median(x: List<Double>): Double {
        val s = x.sorted(); val n = s.size
        return if (n % 2 == 1) s[n / 2] else (s[n / 2 - 1] + s[n / 2]) / 2
    }

    /** The app's usual day: the median of its previous full days (days without use count as 0). */
    fun usual(history: List<Long>): Long = if (history.isEmpty()) 0 else median(history.map { it.toDouble() }).toLong()

    /**
     * Today is unusual when it is over 50 MB, over 3x the app's median day and over the median by 5 robust standard
     * deviations (1.4826 x MAD). Never before [LEARNING_DAYS] days of learning.
     */
    fun isUnusual(today: Long, history: List<Long>, learnedDays: Int): Boolean {
        if (learnedDays < LEARNING_DAYS || history.size < LEARNING_DAYS) return false
        val h = history.map { it.toDouble() }
        val med = median(h)
        val mad = median(h.map { Math.abs(it - med) })
        return today > maxOf(MIN_BYTES.toDouble(), FACTOR * med, med + MADS * 1.4826 * mad)
    }
}

/** What the Network tab calls the Guard's state. */
enum class GuardPhase {
    PAUSED, LEARNING, PROTECTING;

    companion object {
        /** learnedDays is null when data use is not being learnt (no Usage access). */
        fun of(running: Boolean, privateDnsServer: String?, learnedDays: Int?) = when {
            !running || privateDnsServer != null -> PAUSED
            learnedDays != null && learnedDays < UsageRule.LEARNING_DAYS -> LEARNING
            else -> PROTECTING
        }
    }
}

const val UNKNOWN_APP = "Unknown app"

/** Labels written by earlier builds ("App 10209") are a number, not a name. */
fun displayLabel(label: String) = if (label.matches(Regex("App \\d+"))) UNKNOWN_APP else label

/** "Unknown app 1", "Unknown app 2": one stable number per app identity (its uid key), so different apps stay apart. */
class UnknownNames(private val load: (String) -> Int, private val count: () -> Int, private val save: (String, Int) -> Unit) {
    @Synchronized
    fun label(key: String, label: String): String {
        val shown = displayLabel(label)
        // without a uid there is nothing to tell two apps apart, so no number is invented
        if (!key.startsWith("uid:") || !shown.startsWith(UNKNOWN_APP)) return shown
        var n = load(key)
        if (n == 0) { n = count() + 1; save(key, n) }
        return "$UNKNOWN_APP $n"
    }
}

/** One app's lookups of one domain today, as stored. */
data class LookupRow(val app: String, val label: String, val domain: String, val n: Int)

data class AppDay(val app: String, val label: String, val lookups: Int, val domains: Int, val alerts: Int, val keys: List<String> = listOf(app))

/** Rows with the same name are one app (true duplicates merged); busiest first. */
fun mergeApps(rows: List<LookupRow>, alerts: Map<String, Int>): List<AppDay> = rows.groupBy { it.label }.map { (label, r) ->
    val keys = r.map { it.app }.distinct()
    AppDay(keys.first(), label, r.sumOf { it.n }, r.map { it.domain }.distinct().size, keys.sumOf { alerts[it] ?: 0 }, keys)
}.sortedByDescending { it.lookups }
