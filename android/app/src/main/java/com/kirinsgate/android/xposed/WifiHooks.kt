package com.kirinsgate.android.xposed

import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XposedBridge
import de.robv.android.xposed.callbacks.XC_LoadPackage

/**
 * Vector 2: Wi-Fi environment sanitization (prevents BSSID geolocation & SSID leaks).
 */
object WifiHooks {
    private const val GROUP = "WifiHooks"

    fun install(lpparam: XC_LoadPackage.LoadPackageParam, pkg: String, reader: StealthConfigReader) {
        val enabled: () -> Boolean = {
            reader.current()?.let { it.isValid() && it.flags.wifi } == true
        }

        HookTelemetry.safeHook(pkg, GROUP, "WifiManager.getScanResults") {
            XposedBridge.hookAllMethods(WifiManager::class.java, "getScanResults", object : XC_MethodHook() {
                override fun afterHookedMethod(param: MethodHookParam) {
                    if (enabled()) {
                        param.result = emptyList<Any>()
                    }
                }
            })
        }

        HookTelemetry.safeHook(pkg, GROUP, "WifiInfo.getBSSID") {
            XposedBridge.hookAllMethods(WifiInfo::class.java, "getBSSID", object : XC_MethodHook() {
                override fun afterHookedMethod(param: MethodHookParam) {
                    if (enabled()) {
                        param.result = HookGuardrails.SANITIZED_BSSID
                    }
                }
            })
        }

        HookTelemetry.safeHook(pkg, GROUP, "WifiInfo.getSSID") {
            XposedBridge.hookAllMethods(WifiInfo::class.java, "getSSID", object : XC_MethodHook() {
                override fun afterHookedMethod(param: MethodHookParam) {
                    if (enabled()) {
                        param.result = HookGuardrails.SANITIZED_SSID
                    }
                }
            })
        }
    }
}
