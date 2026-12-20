package com.kirinsgate.android.xposed

import android.telephony.SubscriptionInfo
import android.telephony.TelephonyManager
import com.kirinsgate.android.model.StealthProfile
import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XposedBridge
import de.robv.android.xposed.callbacks.XC_LoadPackage
import java.util.Locale

/**
 * Vector 1: SIM & Cellular spoofing (TelephonyManager + SubscriptionInfo).
 */
object TelephonyHooks {
    private const val GROUP = "TelephonyHooks"

    fun install(lpparam: XC_LoadPackage.LoadPackageParam, pkg: String, reader: StealthConfigReader) {
        val activeProfile: () -> StealthProfile? = {
            reader.current()?.takeIf { it.isValid() && it.flags.telephony }
        }

        val tmClass = TelephonyManager::class.java
        hookAll(pkg, "getSimCountryIso", tmClass, "getSimCountryIso") {
            activeProfile()?.country?.lowercase(Locale.US)
        }
        hookAll(pkg, "getNetworkCountryIso", tmClass, "getNetworkCountryIso") {
            activeProfile()?.country?.lowercase(Locale.US)
        }
        hookAll(pkg, "getSimOperator", tmClass, "getSimOperator") {
            activeProfile()?.let { it.mcc + it.mnc }?.takeIf { it.isNotEmpty() }
        }
        hookAll(pkg, "getNetworkOperator", tmClass, "getNetworkOperator") {
            activeProfile()?.let { it.mcc + it.mnc }?.takeIf { it.isNotEmpty() }
        }
        hookAll(pkg, "getSimOperatorName", tmClass, "getSimOperatorName") {
            activeProfile()?.operatorName?.takeIf { it.isNotEmpty() }
        }
        hookAll(pkg, "getNetworkOperatorName", tmClass, "getNetworkOperatorName") {
            activeProfile()?.operatorName?.takeIf { it.isNotEmpty() }
        }
        hookAll(pkg, "getAllCellInfo", tmClass, "getAllCellInfo") {
            if (activeProfile() != null) emptyList<Any>() else null
        }
        HookTelemetry.safeHook(pkg, GROUP, "getCellLocation") {
            XposedBridge.hookAllMethods(tmClass, "getCellLocation", object : XC_MethodHook() {
                override fun afterHookedMethod(param: MethodHookParam) {
                    if (activeProfile() != null) {
                        param.result = null
                    }
                }
            })
        }

        val subClass = SubscriptionInfo::class.java
        hookAll(pkg, "SubscriptionInfo.getCountryIso", subClass, "getCountryIso") {
            activeProfile()?.country?.lowercase(Locale.US)
        }
        hookAll(pkg, "SubscriptionInfo.getMccString", subClass, "getMccString") {
            activeProfile()?.mcc?.takeIf { it.isNotEmpty() }
        }
        hookAll(pkg, "SubscriptionInfo.getMncString", subClass, "getMncString") {
            activeProfile()?.mnc?.takeIf { it.isNotEmpty() }
        }
        hookAll(pkg, "SubscriptionInfo.getCarrierName", subClass, "getCarrierName") {
            activeProfile()?.operatorName?.takeIf { it.isNotEmpty() }
        }
    }

    private fun hookAll(
        pkg: String,
        hookName: String,
        clazz: Class<*>,
        methodName: String,
        valueProvider: () -> Any?
    ) {
        HookTelemetry.safeHook(pkg, GROUP, hookName) {
            XposedBridge.hookAllMethods(clazz, methodName, object : XC_MethodHook() {
                override fun afterHookedMethod(param: MethodHookParam) {
                    runCatching {
                        val replacement = valueProvider()
                        if (replacement != null) {
                            param.result = replacement
                        }
                    }
                }
            })
        }
    }
}
