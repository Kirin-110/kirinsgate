package com.kirinsgate.android.xposed

import android.provider.Settings
import com.kirinsgate.android.model.StealthProfile
import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XposedBridge
import de.robv.android.xposed.XposedHelpers
import de.robv.android.xposed.callbacks.XC_LoadPackage

/**
 * Vector 7: Optional per-app ANDROID_ID isolation and zeroed Advertising ID (GAID).
 */
object IdentityHooks {
    private const val GROUP = "IdentityHooks"

    fun install(lpparam: XC_LoadPackage.LoadPackageParam, pkg: String, reader: StealthConfigReader) {
        val activeProfile: () -> StealthProfile? = {
            reader.current()?.takeIf { it.isValid() && it.flags.identity }
        }

        // 1. Per-app deterministic Settings.Secure.ANDROID_ID.
        HookTelemetry.safeHook(pkg, GROUP, "Settings.Secure.getString") {
            XposedBridge.hookAllMethods(Settings.Secure::class.java, "getString", object : XC_MethodHook() {
                override fun afterHookedMethod(param: MethodHookParam) {
                    val key = param.args.getOrNull(1) as? String ?: return
                    if (key == Settings.Secure.ANDROID_ID) {
                        activeProfile()?.let { p ->
                            param.result = HookGuardrails.deterministicAndroidId(pkg, p.country)
                        }
                    }
                }
            })
        }

        // 2. Zero out Google Advertising ID (GAID) if the app bundles Play Services Ads Identifier client.
        val adInfoClass = runCatching {
            XposedHelpers.findClassIfExists(
                "com.google.android.gms.ads.identifier.AdvertisingIdClient\$Info",
                lpparam.classLoader
            )
        }.getOrNull()

        if (adInfoClass != null) {
            HookTelemetry.safeHook(pkg, GROUP, "AdvertisingIdClient.Info.getId") {
                XposedBridge.hookAllMethods(adInfoClass, "getId", object : XC_MethodHook() {
                    override fun afterHookedMethod(param: MethodHookParam) {
                        if (activeProfile() != null) {
                            param.result = HookGuardrails.ZERO_ADVERTISING_ID
                        }
                    }
                })
            }
            HookTelemetry.safeHook(pkg, GROUP, "AdvertisingIdClient.Info.isLimitAdTrackingEnabled") {
                XposedBridge.hookAllMethods(adInfoClass, "isLimitAdTrackingEnabled", object : XC_MethodHook() {
                    override fun afterHookedMethod(param: MethodHookParam) {
                        if (activeProfile() != null) {
                            param.result = true
                        }
                    }
                })
            }
        }
    }
}
