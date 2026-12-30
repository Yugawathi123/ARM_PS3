package yuga.app.sms

import threat.v2.EvidenceV2
import yuga.app.AppContainer
import yuga.app.Masker

/** What an SMS warning may show: never the message, never an unmasked number. */
data class SmsWarning(
    val verdict: String, val domain: String?, val signalIds: List<String>, val facts: List<String>, val sender: String,
)

/** Turns a checked message into what may be kept and shown. No network code and no logging in this package. */
object SmsCheck {
    /** Remembers the warned link domains (automatic, shared and pasted checks alike). */
    fun remember(c: AppContainer, ev: EvidenceV2) {
        if (!FlagPolicy.isWarning(ev.verdict)) return
        val why = FlagPolicy.reason(ev.signals) ?: return
        val policy = FlagPolicy(c.engine.norm)
        c.engine.rules.extractLinks(ev.text).mapNotNull { policy.flaggable(it.info.hostAscii) }.distinct().forEach {
            c.flagged.add(Flagged(it, why.id, why.fact, ev.verdict, System.currentTimeMillis()))
        }
    }

    /**
     * Checks one incoming message held only in memory. Null for a message that needs no warning: nothing at all is kept
     * about it.
     */
    fun check(c: AppContainer, address: String, body: String): SmsWarning? {
        val ev = c.engine.analyze(body, "sms")
        if (!FlagPolicy.isWarning(ev.verdict)) return null
        remember(c, ev)
        val link = c.engine.rules.extractLinks(ev.text).firstOrNull { !it.official }
        val why = FlagPolicy.reason(ev.signals)
        val signals = listOfNotNull(why) + ev.signals.filter { it !== why }
        return SmsWarning(ev.verdict, link?.info?.etld1?.ifEmpty { null } ?: link?.info?.hostAscii,
            signals.map { it.id }, signals.map { it.fact }, Masker.sender(address))
    }
}
