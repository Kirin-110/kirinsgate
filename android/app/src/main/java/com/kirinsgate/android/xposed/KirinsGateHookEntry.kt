package com.kirinsgate.android.xposed

import de.robv.android.xposed.IXposedHookLoadPackage
import de.robv.android.xposed.XC_MethodReplacement
import de.robv.android.xposed.XposedBridge
import de.robv.android.xposed.XposedHelpers
import de.robv.android.xposed.callbacks.XC_LoadPackage

/**
 * Scoped LSPosed entry point (`assets/xposed_init`).
 *
 * Guardrails:
 * 1. Inside `com.kirinsgate.android`, ONLY hooks [LSPosedStatus.isActive] -> `true`.
 * 2. Immediately returns for `android`, `system`, `system_server`, `com.google.android.gms`,
 *    and all other critical system packages.
 * 3. Reads stealth config from `XSharedPreferences` with SELinux-independent fallback to
 *    raw loopback `127.0.0.1:47835/api/stealth-profile`, and wraps every hook in
 *    [HookTelemetry.safeHook] so Android 16/17 API changes never crash apps.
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
            XposedBridge.log("KirinsGate: skipped $pkg (reason=blocked_system_package)")
            return
        }

        // 3. Load stealth profile via XSharedPreferences or loopback fallback; skip if absent/not targeted.
        val reader = StealthConfigReader()
        val initialProfile = reader.current(forceReload = true)
        if (initialProfile == null || !initialProfile.isValid()) {
            XposedBridge.log("KirinsGate: skipped $pkg (reason=no_stealth_profile, source=${reader.lastSource})")
            return
        }
        if (!HookGuardrails.shouldHookPackage(pkg, initialProfile)) {
            XposedBridge.log("KirinsGate: skipped $pkg (reason=not_in_protected_packages, source=${reader.lastSource}, country=${initialProfile.country})")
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

        val f = initialProfile.flags
        XposedBridge.log(
            "KirinsGate: installed hooks for $pkg (source=${reader.lastSource}, country=${initialProfile.country}, " +
                "flags=tel:${f.telephony},wifi:${f.wifi},loc:${f.location},tz:${f.timeLocale},net:${f.network},ble:${f.bluetooth},id:${f.identity})"
        )
    }
}
