# Keep LSPosed entry point and status hook target intact.
-keep class com.kirinsgate.android.xposed.KirinsGateHookEntry { *; }
-keep class com.kirinsgate.android.xposed.LSPosedStatus { *; }
-keep class com.kirinsgate.android.xposed.** { *; }
-dontwarn de.robv.android.xposed.**
