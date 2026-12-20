package com.kirinsgate.android.xposed

import android.content.res.Configuration
import android.content.res.Resources
import android.os.LocaleList
import android.system.Os
import android.webkit.WebView
import android.webkit.WebViewClient
import com.kirinsgate.android.model.StealthProfile
import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XposedBridge
import de.robv.android.xposed.XposedHelpers
import de.robv.android.xposed.callbacks.XC_LoadPackage
import java.util.Locale
import java.util.TimeZone

/**
 * Vector 4: Per-app TimeZone & Locale alignment across Java (`java.util.TimeZone`),
 * Android ICU (`android.icu.util.TimeZone`), `SystemProperties` (`persist.sys.timezone`),
 * `Configuration`/`Resources`, and sandboxed WebView JS (`Intl.DateTimeFormat` +
 * `Date.prototype.getTimezoneOffset`).
 */
object TimeLocaleHooks {
    private const val GROUP = "TimeLocaleHooks"

    fun install(lpparam: XC_LoadPackage.LoadPackageParam, pkg: String, reader: StealthConfigReader) {
        val activeProfile: () -> StealthProfile? = {
            reader.current()?.takeIf { it.isValid() && it.flags.timeLocale }
        }

        val buildCurrentShim: () -> String? = {
            activeProfile()?.timezone?.let { tzId ->
                val jsOff = HookGuardrails.jsTimezoneOffsetMinutes(tzId)
                HookGuardrails.buildWebViewTimezoneShim(tzId, jsOff).takeIf { it.isNotEmpty() }
            }
        }

        // Apply immediately at app process startup (Java + Android ICU + native TZ env).
        HookTelemetry.safeHook(pkg, GROUP, "initDefaults") {
            activeProfile()?.let { p ->
                val tz = TimeZone.getTimeZone(p.timezone)
                if (tz.id == p.timezone) {
                    runCatching { TimeZone.setDefault(tz) }
                    runCatching { Os.setenv("TZ", p.timezone, true) }
                    runCatching {
                        val icuTz = android.icu.util.TimeZone.getTimeZone(p.timezone)
                        if (icuTz != null && icuTz.id == p.timezone) {
                            XposedHelpers.callStaticMethod(
                                android.icu.util.TimeZone::class.java,
                                "setDefault",
                                icuTz
                            )
                        }
                    }
                }
                runCatching { Locale.setDefault(HookGuardrails.parseLocale(p.locale)) }
            }
        }

        // 1. Java TimeZone & Locale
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

        HookTelemetry.safeHook(pkg, GROUP, "ICU.TimeZone.getDefault") {
            XposedBridge.hookAllMethods(android.icu.util.TimeZone::class.java, "getDefault", object : XC_MethodHook() {
                override fun afterHookedMethod(param: MethodHookParam) {
                    val tzId = activeProfile()?.timezone ?: return
                    val icuTz = android.icu.util.TimeZone.getTimeZone(tzId)
                    if (icuTz != null && icuTz.id == tzId) {
                        param.result = icuTz.clone()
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

        // 2. SystemProperties.get("persist.sys.timezone")
        val sysPropsClass = runCatching {
            XposedHelpers.findClassIfExists("android.os.SystemProperties", lpparam.classLoader)
        }.getOrNull()
        if (sysPropsClass != null) {
            HookTelemetry.safeHook(pkg, GROUP, "SystemProperties.get") {
                XposedBridge.hookAllMethods(sysPropsClass, "get", object : XC_MethodHook() {
                    override fun afterHookedMethod(param: MethodHookParam) {
                        val key = param.args.firstOrNull() as? String ?: return
                        if (key == "persist.sys.timezone") {
                            activeProfile()?.timezone?.takeIf { it.isNotEmpty() }?.let { tzId ->
                                param.result = tzId
                            }
                        }
                    }
                })
            }
        }

        // 3. WebView JS TimeZone shim (works even with sandboxed Android 16 WebView renderers).
        HookTelemetry.safeHook(pkg, GROUP, "WebView.evaluateJavascript") {
            XposedBridge.hookAllMethods(WebView::class.java, "evaluateJavascript", object : XC_MethodHook() {
                override fun beforeHookedMethod(param: MethodHookParam) {
                    val script = param.args.firstOrNull() as? String ?: return
                    if (script.isBlank() || script.startsWith(HookGuardrails.WEBVIEW_TZ_SHIM_MARKER)) {
                        return
                    }
                    val shim = buildCurrentShim() ?: return
                    param.args[0] = "$shim\n$script"
                }
            })
        }

        HookTelemetry.safeHook(pkg, GROUP, "WebViewClient.onPageStarted") {
            XposedBridge.hookAllMethods(WebViewClient::class.java, "onPageStarted", object : XC_MethodHook() {
                override fun afterHookedMethod(param: MethodHookParam) {
                    val view = param.args.firstOrNull() as? WebView ?: return
                    val shim = buildCurrentShim() ?: return
                    runCatching {
                        view.evaluateJavascript(shim, null)
                    }
                }
            })
        }
    }
}
