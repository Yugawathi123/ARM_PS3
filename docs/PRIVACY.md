# Privacy: what Expose reads, keeps and sends

## SMS (only if "Check new SMS automatically" is on; off by default)
- Permission: `RECEIVE_SMS` only. New messages only. No `READ_SMS`, not the default SMS app, no notification access.
- The message and sender are held in memory while they are checked. A message with no warning leaves nothing behind,
  missed-call alerts included.
- A warning notification shows the site name written so it cannot be tapped (`site[.]top`), a reason and a masked
  sender (`98******10`). The lock screen shows only "Expose warning". Android keeps notifications in its own history.
- The message is never saved. For a warned link only the site name, the reason and the time are kept, encrypted, for
  30 days. Link shorteners, shared hosting, very popular sites and IP addresses are not kept.
- The SMS code (`yuga/app/sms`) has no network API and writes no log (checked by a JVM test).
- Llama never receives the message. It gets the reason sentences and site names; long numbers and codes are replaced
  by `[NUMBER]` and `[OTP]`.

## Pasted and shared checks
History keeps the checked text for 30 days, encrypted, with codes, account numbers and phone numbers masked.

## Network
Only the Network Guard uses the network, to forward your apps' DNS lookups. Android grants INTERNET to a whole app, so
"the SMS code cannot reach the network" rests on the code and its test, not on an operating-system boundary.

## Backup and deletion
App data is excluded from cloud backup and device-to-device transfer (`allowBackup="false"` and extraction rules).
Settings → Delete all my data removes History, warnings, the Guard log, blocked sites, flagged sites and settings. The
downloaded Llama model is not user data and stays.

## Limits
A force-stopped app receives no SMS; some phones force-stop apps swiped away from recents. RCS chat messages, and SMS
arriving before the first unlock after a restart, are not checked. Android 15 may ask a person installing the APK file
to "Allow restricted settings" before the SMS permission can be given. The app targets Android 16 (API 36) because apps
targeting Android 17 receive OTP texts three hours late unless they are the default SMS app. A "contacted" warning
means a lookup happened; a messaging app's link preview can cause one.

## Libraries that run inside the app
Runtime dependencies (`gradlew :app:dependencies --configuration releaseRuntimeClasspath`): AndroidX (Compose,
lifecycle, core and related), Kotlin and kotlinx.coroutines, JSpecify, Guava's listenablefuture, ExecuTorch with
fbjni and SoLoader, SQLCipher with androidx.sqlite. None is used by Expose to connect anywhere. Any library in an app
with the INTERNET permission *could* use the network: this is not proven impossible by reading the list.

### Full list
```
androidx.activity:activity-compose:1.13.0
androidx.activity:activity-ktx:1.13.0
androidx.activity:activity:1.13.0
androidx.annotation:annotation-experimental:1.4.1
androidx.annotation:annotation-jvm:1.9.1
androidx.annotation:annotation:1.9.1
androidx.arch.core:core-common:2.2.0
androidx.arch.core:core-runtime:2.2.0
androidx.autofill:autofill:1.0.0
androidx.collection:collection-jvm:1.5.0
androidx.collection:collection-ktx:1.5.0
androidx.collection:collection:1.5.0
androidx.compose.animation:animation-android:1.10.4
androidx.compose.animation:animation-core-android:1.10.4
androidx.compose.animation:animation-core:1.10.4
androidx.compose.animation:animation:1.10.4
androidx.compose.foundation:foundation-android:1.10.4
androidx.compose.foundation:foundation-layout-android:1.10.4
androidx.compose.foundation:foundation-layout:1.10.4
androidx.compose.foundation:foundation:1.10.4
androidx.compose.material3:material3-android:1.4.0
androidx.compose.material3:material3:1.4.0
androidx.compose.material:material-ripple-android:1.10.4
androidx.compose.material:material-ripple:1.10.4
androidx.compose.runtime:runtime-android:1.10.4
androidx.compose.runtime:runtime-annotation-android:1.10.4
androidx.compose.runtime:runtime-annotation:1.10.4
androidx.compose.runtime:runtime-retain-android:1.10.4
androidx.compose.runtime:runtime-retain:1.10.4
androidx.compose.runtime:runtime-saveable-android:1.10.4
androidx.compose.runtime:runtime-saveable:1.10.4
androidx.compose.runtime:runtime:1.10.4
androidx.compose.ui:ui-android:1.10.4
androidx.compose.ui:ui-geometry-android:1.10.4
androidx.compose.ui:ui-geometry:1.10.4
androidx.compose.ui:ui-graphics-android:1.10.4
androidx.compose.ui:ui-graphics:1.10.4
androidx.compose.ui:ui-text-android:1.10.4
androidx.compose.ui:ui-text:1.10.4
androidx.compose.ui:ui-tooling-preview-android:1.10.4
androidx.compose.ui:ui-tooling-preview:1.10.4
androidx.compose.ui:ui-unit-android:1.10.4
androidx.compose.ui:ui-unit:1.10.4
androidx.compose.ui:ui-util-android:1.10.4
androidx.compose.ui:ui-util:1.10.4
androidx.compose.ui:ui:1.10.4
androidx.compose:compose-bom:2026.02.01
androidx.concurrent:concurrent-futures:1.1.0
androidx.core:core-ktx:1.18.0
androidx.core:core-viewtree:1.0.0
androidx.core:core:1.18.0
androidx.customview:customview-poolingcontainer:1.0.0
androidx.documentfile:documentfile:1.0.0
androidx.dynamicanimation:dynamicanimation:1.0.0
androidx.emoji2:emoji2:1.4.0
androidx.graphics:graphics-path:1.0.1
androidx.interpolator:interpolator:1.0.0
androidx.legacy:legacy-support-core-utils:1.0.0
androidx.lifecycle:lifecycle-common-java8:2.9.4
androidx.lifecycle:lifecycle-common-jvm:2.9.4
androidx.lifecycle:lifecycle-common:2.9.4
androidx.lifecycle:lifecycle-livedata-core-ktx:2.9.4
androidx.lifecycle:lifecycle-livedata-core:2.9.4
androidx.lifecycle:lifecycle-livedata:2.9.4
androidx.lifecycle:lifecycle-process:2.9.4
androidx.lifecycle:lifecycle-runtime-android:2.9.4
androidx.lifecycle:lifecycle-runtime-compose-android:2.9.4
androidx.lifecycle:lifecycle-runtime-compose:2.9.4
androidx.lifecycle:lifecycle-runtime-ktx-android:2.9.4
androidx.lifecycle:lifecycle-runtime-ktx:2.9.4
androidx.lifecycle:lifecycle-runtime:2.9.4
androidx.lifecycle:lifecycle-viewmodel-android:2.9.4
androidx.lifecycle:lifecycle-viewmodel-compose-android:2.9.4
androidx.lifecycle:lifecycle-viewmodel-compose:2.9.4
androidx.lifecycle:lifecycle-viewmodel-ktx:2.9.4
androidx.lifecycle:lifecycle-viewmodel-savedstate-android:2.9.4
androidx.lifecycle:lifecycle-viewmodel-savedstate:2.9.4
androidx.lifecycle:lifecycle-viewmodel:2.9.4
androidx.loader:loader:1.0.0
androidx.localbroadcastmanager:localbroadcastmanager:1.0.0
androidx.navigationevent:navigationevent-android:1.0.0
androidx.navigationevent:navigationevent-compose-android:1.0.0
androidx.navigationevent:navigationevent-compose:1.0.0
androidx.navigationevent:navigationevent:1.0.0
androidx.print:print:1.0.0
androidx.profileinstaller:profileinstaller:1.4.0
androidx.savedstate:savedstate-android:1.3.2
androidx.savedstate:savedstate-compose-android:1.3.2
androidx.savedstate:savedstate-compose:1.3.2
androidx.savedstate:savedstate-ktx:1.3.2
androidx.savedstate:savedstate:1.3.2
androidx.sqlite:sqlite-android:2.6.2
androidx.sqlite:sqlite:2.6.2
androidx.startup:startup-runtime:1.1.1
androidx.tracing:tracing:1.2.0
androidx.transition:transition:1.6.0
androidx.versionedparcelable:versionedparcelable:1.1.1
androidx.window:window-core-android:1.5.0
androidx.window:window-core:1.5.0
androidx.window:window:1.5.0
com.facebook.fbjni:fbjni:0.7.0
com.facebook.soloader:nativeloader:0.10.5
com.google.guava:listenablefuture:1.0
net.zetetic:sqlcipher-android:4.20.0
org.jetbrains.kotlin:kotlin-stdlib:2.2.10
org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0
org.jetbrains.kotlinx:kotlinx-coroutines-bom:1.9.0
org.jetbrains.kotlinx:kotlinx-coroutines-core-jvm:1.9.0
org.jetbrains.kotlinx:kotlinx-coroutines-core:1.9.0
org.jetbrains.kotlinx:kotlinx-serialization-bom:1.7.3
org.jetbrains.kotlinx:kotlinx-serialization-core-jvm:1.7.3
org.jetbrains.kotlinx:kotlinx-serialization-core:1.7.3
org.jetbrains:annotations:23.0.0
org.jspecify:jspecify:1.0.0
org.pytorch:executorch-android:1.4.0
```
