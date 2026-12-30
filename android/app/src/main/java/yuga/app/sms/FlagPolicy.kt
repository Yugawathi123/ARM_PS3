package yuga.app.sms

import threat.v2.SignalV2
import threat.v2.UrlNorm

/** A long message arrives in several parts: they are joined per sender, in order, before checking. */
object SmsParts {
    fun join(parts: List<Pair<String, String>>): Map<String, String> =
        parts.groupBy({ it.first }, { it.second }).mapValues { it.value.joinToString("") }
}

/** Which site names from a warned message are worth remembering, and why. Pure: the JVM tests cover it. */
class FlagPolicy(private val norm: UrlNorm) {
    /**
     * The registrable domain of a link, or null when remembering it would make false matches: link shorteners, shared
     * hosting and form platforms, very popular sites and bare IP addresses.
     */
    fun flaggable(host: String): String? {
        val i = norm.parse("http://$host/")
        if (!i.valid || i.isIp || norm.isShortener(i) || norm.isUserContent(i) || norm.isAllowlisted(i)) return null
        return i.etld1.ifEmpty { null }
    }

    companion object {
        private val ORDER = listOf("critical", "medium", "high")

        /** The signal that best says why: known-bad first, then rule severity, then the models. */
        fun reason(signals: List<SignalV2>): SignalV2? =
            signals.minByOrNull { s -> ORDER.indexOf(s.severity).let { if (it < 0) ORDER.size else it } }

        fun isWarning(verdict: String) = verdict == "HIGH_RISK" || verdict == "SUSPICIOUS"

        /** "sbi-kyc.top" -> "sbi-kyc[.]top": readable, and nothing turns it into a tappable link. */
        fun defang(domain: String) = domain.replace(".", "[.]")
    }
}
