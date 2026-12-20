package com.kirinsgate.android.xposed

import android.content.res.Configuration
import android.content.res.Resources
import android.os.LocaleList
import android.system.Os
import com.kirinsgate.android.model.StealthProfile
import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XposedBridge
import de.robv.android.xposed.callbacks.XC_LoadPackage
import java.util.Locale
import java.util.TimeZone

/**
 * Vector 4: Per-app TimeZone & Locale alignment (propagates into WebView / JS Intl.DateTimeFormat).
 */
object TimeLocaleHooks {
    private const val GROUP = "TimeLocaleHooks"

    fun install(lpparam: XC_LoadPackage.LoadPackageParam, pkg: String, reader: StealthConfigReader) {
        val activeProfile: () -> StealthProfile? = {
            reader.current()?.takeIf { it.isValid() && it.flags.timeLocale }
        }

        // Apply immediately at app process startup (including native TZ env) so early
        // ICU / Chromium WebView Intl.DateTimeFormat & navigator.language pick up VPN country.
        HookTelemetry.safeHook(pkg, GROUP, "initDefaults") {
            activeProfile()?.let { p ->
                val tz = TimeZone.getTimeZone(p.timezone)
                if (tz.id == p.timezone) {
                    runCatching { TimeZone.setDefault(tz) }
                    runCatching { Os.setenv("TZ", p.timezone, true) }
                }
                runCatching { Locale.setDefault(HookGuardrails.parseLocale(p.locale)) }
            }
        }

        HookTelemetry.safeHook(pkg, GROUP, "TimeZone.getDefault") {
            XposedBridge.hookAllMethods(TimeZone::class.java, "getDefault", object : XC_MethodHook() {
                override fun afterHookedMethod(param: MethodHookParam) {
                    val tzId = activeProfile()?.timezone ?: return
                    val tz = TimeZone.getTimeZone(tzId)
                    if (tz.id == tzId) {
                        param.result = tz
                    }
                }
            })
        }

        HookTelemetry.safeHook(pkg, GROUP, "Locale.getDefault") {
            XposedBridge.hookAllMethods(Locale::class.java, "getDefault", object : XC_MethodHook() {
                override fun afterHookedMethod(param: MethodHookParam) {
                    val locTag = activeProfile()?.locale ?: return
                    param.result = HookGuardrails.parseLocale(locTag)
                }
            })
        }

        HookTelemetry.safeHook(pkg, GROUP, "Configuration.getLocales") {
            XposedBridge.hookAllMethods(Configuration::class.java, "getLocales", object : XC_MethodHook() {
                override fun afterHookedMethod(param: MethodHookParam) {
                    val locTag = activeProfile()?.locale ?: return
                    param.result = LocaleList(HookGuardrails.parseLocale(locTag))
                }
            })
        }

        HookTelemetry.safeHook(pkg, GROUP, "Resources.getConfiguration") {
            XposedBridge.hookAllMethods(Resources::class.java, "getConfiguration", object : XC_MethodHook() {
                override fun afterHookedMethod(param: MethodHookParam) {
                    val locTag = activeProfile()?.locale ?: return
                    val cfg = param.result as? Configuration ?: return
                    runCatching {
                        val loc = HookGuardrails.parseLocale(locTag)
                        cfg.setLocales(LocaleList(loc))
                    }
                }
            })
        }
    }
}
