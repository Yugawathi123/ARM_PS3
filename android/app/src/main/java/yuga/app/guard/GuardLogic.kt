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
