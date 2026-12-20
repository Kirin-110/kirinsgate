package com.kirinsgate.android.xposed

import de.robv.android.xposed.IXposedHookLoadPackage
import de.robv.android.xposed.XC_MethodReplacement
import de.robv.android.xposed.XposedHelpers
import de.robv.android.xposed.callbacks.XC_LoadPackage

/**
 * Scoped LSPosed entry point (`assets/xposed_init`).
 *
 * Guardrails:
 * 1. Inside `com.kirinsgate.android`, ONLY hooks [LSPosedStatus.isActive] -> `true`.
 * 2. Immediately returns for `android`, `system`, `system_server`, `com.google.android.gms`,
 *    and all other critical system packages.
 * 3. Reads stealth config exclusively via SELinux-safe `XSharedPreferences` and wraps every
 *    hook installation in [HookTelemetry.safeHook] so Android 16/17 API changes never crash apps.
 */
class KirinsGateHookEntry : IXposedHookLoadPackage {

    override fun handleLoadPackage(lpparam: XC_LoadPackage.LoadPackageParam) {
        val pkg = lpparam.packageName ?: return

        // 1. Self-status indicator inside Kirins;Gate Control Panel APK.
        if (HookGuardrails.isSelfPackage(pkg)) {
            runCatching {
                XposedHelpers.findAndHookMethod(
                    LSPosedStatus::class.java.name,
                    lpparam.classLoader,
                    "isActive",
                    XC_MethodReplacement.returnConstant(true)
                )
            }
            return
        }

        // 2. Hard safety fuse: never hook Android OS or Google Play Services.
        if (HookGuardrails.isBlockedPackage(pkg)) {
            return
        }

        // 3. Load stealth profile via XSharedPreferences; do nothing if absent or not targeted.
        val reader = StealthConfigReader()
        val initialProfile = reader.current(forceReload = true)
        if (!HookGuardrails.shouldHookPackage(pkg, initialProfile)) {
            return
        }

        // 4. Install the 7 isolated hook groups (each checks its live flag dynamically).
        TelephonyHooks.install(lpparam, pkg, reader)
        WifiHooks.install(lpparam, pkg, reader)
        LocationHooks.install(lpparam, pkg, reader)
        TimeLocaleHooks.install(lpparam, pkg, reader)
        NetworkHooks.install(lpparam, pkg, reader)
        BluetoothHooks.install(lpparam, pkg, reader)
        IdentityHooks.install(lpparam, pkg, reader)
    }
}
