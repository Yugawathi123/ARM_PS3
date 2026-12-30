package yuga.app.ui

import yuga.app.guard.GuardAlert
import java.util.Calendar

/** The words and ordering of the Network tab. Pure, so the JVM tests cover them. Changes no detection. */
object GuardText {
    /** Same local calendar day as the Guard log uses. */
    fun sameDay(a: Long, b: Long): Boolean {
        fun key(ms: Long) = Calendar.getInstance().run { timeInMillis = ms; get(Calendar.YEAR) * 1000 + get(Calendar.DAY_OF_YEAR) }
        return key(a) == key(b)
    }

    /** Today's warnings: High risk first, then newest. */
    fun today(alerts: List<GuardAlert>, now: Long): List<GuardAlert> = alerts.filter { sameDay(it.lastMs, now) }
        .sortedWith(compareByDescending<GuardAlert> { it.verdict == "HIGH_RISK" }.thenByDescending { it.lastMs })

    fun earlier(alerts: List<GuardAlert>, now: Long): List<GuardAlert> =
        alerts.filter { !sameDay(it.lastMs, now) }.sortedByDescending { it.lastMs }

    /** The one line of the status card. "Protected" only while the Guard runs and can see the sites. */
    fun status(running: Boolean, starting: Boolean, paused: Boolean, warningsToday: Int): String = when {
        starting -> "Starting..."
        !running -> "Guard is off. Turn it on to get warnings."
        paused -> "Guard is paused. It can't check sites right now."
        warningsToday == 1 -> "1 warning today. Tap to see it."
        warningsToday > 1 -> "$warningsToday warnings today. Tap to see them."
        else -> "You're protected. No dangerous sites found today."
    }

    const val TEST_WARNING = "Test warning: this is not a real threat"
    const val DEBUGGING_ACTION = "Turn off USB and wireless debugging if you are not using it"

    /** The steps shown under "What to do". For ADB shell there is no app to uninstall: say what to turn off instead. */
    fun actions(ids: List<String>, fromAdbShell: Boolean, text: (String) -> String): List<String> =
        ids.map { if (fromAdbShell && (it == "app_settings" || it == "keep_guard_on")) DEBUGGING_ACTION + "." else text(it) }.distinct()

    /** Who wrote the explanation on the page, and why it is the fixed one when it is. */
    fun author(status: String): String = when {
        status == "validated" -> "Explained by the on-device Llama, checked against the facts"
        status.startsWith("rejected") -> "Llama's text was rejected because it failed the fact check. You are seeing the fixed template."
        status == "timeout" -> "Llama took too long. You are seeing the fixed template."
        status == "error" -> "Llama failed to run. You are seeing the fixed template."
        status == "unavailable" -> "Llama is off or not installed. You are seeing the fixed template."
        else -> "Written by the fixed template, not by Llama."
    }

    /** True when Llama was asked and its text is not on the page: shown as a notice, not as small print. */
    fun llamaFailed(status: String) = status.startsWith("rejected") || status in listOf("timeout", "error", "unavailable")

    fun sites(n: Int) = if (n == 1) "1 site checked" else "$n sites checked"

    /** A short plain reason from the signal ids of an alert, the most telling one first. */
    fun reason(signalIds: List<String>, dataUse: Boolean): String = when {
        dataUse -> "Used much more data than usual"
        "sms.linked" in signalIds -> "Contacted a site from a warned message"
        "dns.known_bad" in signalIds -> "On a list of known dangerous sites"
        "dns.hijack" in signalIds -> "This network may be sending you to a fake site"
        "dns.brand_lookalike" in signalIds -> "Looks like a fake copy of a known brand"
        "ml.dga" in signalIds -> "Odd, computer-made address, as harmful apps use"
        "dns.open_wifi" in signalIds -> "This Wi-Fi has no password"
        "dns.beaconing" in signalIds -> "The app keeps contacting it on a timer"
        "dns.resolver_changed" in signalIds -> "Your network's settings changed"
        else -> "Warning signs found"
    }
}
