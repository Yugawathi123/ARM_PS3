#!/usr/bin/env bash
# Expose must never open a network connection of its own (YUGA_NETWORK_ON_PHONE_PROMPT.md). INTERNET is declared only
# so the DNS Guard can pass other apps' DNS lookups on. This fails if:
#  - any app source outside guard/DnsVpnService.kt and guard/DnsOverTls.kt uses a socket, URL connection, HTTP client or WebView;
#  - DnsVpnService.kt creates a socket that is not protect()-ed (i.e. not one of the forwarded lookups);
#  - a networking/analytics library is a dependency.
# The same rules run in the JVM tests (NoOwnConnectionsTest). Usage: scripts/check_no_own_connections.sh
set -euo pipefail
cd "$(dirname "$0")/.."
SRC=android/app/src/main/java
PAT='(Datagram)?Socket\(|SocketChannel|HttpURLConnection|HttpsURLConnection|openConnection\(|openStream\(|URL\(|okhttp|retrofit|ktor|java\.net\.http|WebView|DownloadManager|Volley|firebase|InetAddress\.getByName\(|getAllByName\('
bad=$(grep -rnE "$PAT" "$SRC" --include=*.kt --include=*.java | grep -vE "^$SRC/yuga/app/guard/(DnsVpnService|DnsOverTls)\.kt:" || true)
if [ -n "$bad" ]; then echo "FAIL: network use outside the DNS Guard forwarder:"; echo "$bad"; exit 1; fi
f=$SRC/yuga/app/guard/DnsVpnService.kt
n_sock=$(grep -cE 'DatagramSocket\(\)' "$f"); n_prot=$(grep -cE 'protect\(sock\)' "$f")
if [ "$n_sock" != "$n_prot" ] || grep -qE '[^mdt]Socket\(|ServerSocket|URL\(|HttpURLConnection' "$f"; then
  echo "FAIL: DnsVpnService opens a socket that is not a protected DNS forward ($n_sock sockets, $n_prot protect)"; exit 1; fi
t=$SRC/yuga/app/guard/DnsOverTls.kt
if [ "$(grep -c '= Socket()' "$t")" != 1 ] || ! grep -q 'check(protect(sock))' "$t" || grep -qE 'DatagramSocket|ServerSocket|URL\(|HttpURLConnection|TrustManager|HostnameVerifier' "$t"; then
  echo "FAIL: DnsOverTls must open only one protected, certificate-checked socket"; exit 1; fi
if grep -nE 'okhttp|retrofit|ktor|firebase|analytics|crashlytics|sentry|volley' android/app/build.gradle* android/gradle/libs.versions.toml; then
  echo "FAIL: networking/analytics dependency"; exit 1; fi
echo "OK: no connections of Expose's own (only protected DNS forwarding: UDP in DnsVpnService.kt, TLS in DnsOverTls.kt)"
