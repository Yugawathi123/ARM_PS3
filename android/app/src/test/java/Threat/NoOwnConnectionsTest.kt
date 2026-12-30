package threat

import org.junit.Test
import java.io.File

/**
 * The app never opens a connection of its own (YUGA_NETWORK_ON_PHONE_PROMPT.md). INTERNET is declared only for the DNS
 * Guard's forwarding of other apps' lookups, so: no socket / URL / HTTP / WebView use anywhere except
 * guard/DnsVpnService.kt, and every socket there is protect()-ed (a forwarded lookup). Same rules as
 * scripts/check_no_own_connections.sh. Plus the merged permissions stay within what the prompt allows.
 */
class NoOwnConnectionsTest {
    private val src = File("src/main/java")
    private val pat = Regex("""(Datagram)?Socket\(|SocketChannel|HttpURLConnection|openConnection\(|openStream\(|URL\(|okhttp|retrofit|ktor|java\.net\.http|WebView|DownloadManager|firebase|InetAddress\.getByName\(|getAllByName\(""")

    @Test fun noNetworkUseOutsideTheForwarder() {
        val bad = src.walk().filter { it.isFile && (it.extension == "kt" || it.extension == "java") && it.name != "DnsVpnService.kt" && it.name != "DnsOverTls.kt" }
            .flatMap { f -> f.readLines().mapIndexedNotNull { i, l -> if (pat.containsMatchIn(l)) "${f.path}:${i + 1}: $l" else null } }.toList()
        assert(bad.isEmpty()) { "network use outside the DNS Guard forwarder:\n" + bad.joinToString("\n") }
        val vpn = File(src, "yuga/app/guard/DnsVpnService.kt").readText()
        val sockets = Regex("""DatagramSocket\(\)""").findAll(vpn).count()
        assert(sockets >= 1 && sockets == Regex("""protect\(sock\)""").findAll(vpn).count()) { "unprotected socket in DnsVpnService" }
        assert(!Regex("""[^md]Socket\(|ServerSocket|URL\(|HttpURLConnection""").containsMatchIn(vpn))
        val tls = File(src, "yuga/app/guard/DnsOverTls.kt").readText()
        assert(Regex("""= Socket\(\)""").findAll(tls).count() == 1 && tls.contains("check(protect(sock))")) { "unprotected TLS socket" }
        assert(!Regex("""DatagramSocket|ServerSocket|URL\(|HttpURLConnection|TrustManager|HostnameVerifier""").containsMatchIn(tls))
    }

    @Test fun manifestOnlyHasAllowedPermissions() {
        val m = File("src/main/AndroidManifest.xml").readText()
        val granted = Regex("""<uses-permission android:name="([^"]+)"\s*(tools:node="remove"|tools:ignore="[^"]*")?\s*/>""")
            .findAll(m).filter { it.groupValues[2] != "tools:node=\"remove\"" }.map { it.groupValues[1].substringAfterLast('.') }.toSet()
        val allowed = setOf("INTERNET", "ACCESS_NETWORK_STATE", "FOREGROUND_SERVICE",
            "FOREGROUND_SERVICE_SPECIAL_USE", "POST_NOTIFICATIONS", "PACKAGE_USAGE_STATS",
            "RECEIVE_SMS")        // approved: new SMS only, for the automatic check
        assert(granted.isNotEmpty() && allowed.containsAll(granted)) { "unexpected permissions: ${granted - allowed}" }
        for (f in listOf("READ_SMS", "SEND_SMS", "RECEIVE_MMS", "NOTIFICATION_LISTENER", "QUERY_ALL_PACKAGES", "BIND_ACCESSIBILITY", "READ_CONTACTS", "LOCATION"))
            assert(!Regex("""uses-permission android:name="[^"]*$f[^"]*"\s*/>""").containsMatchIn(m)) { "forbidden permission $f" }
        assert(m.contains("android.permission.BIND_VPN_SERVICE"))
    }

    /** The SMS code has no way to the network and writes nothing to the log: it may not even name those APIs. */
    @Test fun smsCodeHasNoNetworkAndNoLogging() {
        val files = File("src/main/java/yuga/app/sms").listFiles().orEmpty().filter { it.name.endsWith(".kt") }
        assert(files.size >= 5) { "SMS sources not found: $files" }
        val banned = Regex("java\\.net|javax\\.net|Socket|URLConnection|HttpURL|DownloadManager|WebView|android\\.util\\.Log|\\bLog\\.|println|printStackTrace")
        for (f in files) assert(banned.find(f.readText()) == null) { "${f.name}: ${banned.find(f.readText())?.value}" }
    }
}
