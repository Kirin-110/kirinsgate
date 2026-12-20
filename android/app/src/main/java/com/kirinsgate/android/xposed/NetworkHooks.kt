package com.kirinsgate.android.xposed

import android.net.NetworkCapabilities
import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XposedBridge
import de.robv.android.xposed.callbacks.XC_LoadPackage
import java.net.InetAddress
import java.net.InterfaceAddress
import java.net.NetworkInterface
import java.util.Collections

/**
 * Vector 5: Local network interface hiding (WebRTC/LAN IP leak mitigation)
 * and `NetworkCapabilities.TRANSPORT_VPN` masking inside protected apps.
 */
object NetworkHooks {
    private const val GROUP = "NetworkHooks"

    fun install(lpparam: XC_LoadPackage.LoadPackageParam, pkg: String, reader: StealthConfigReader) {
        val enabled: () -> Boolean = {
            reader.current()?.let { it.isValid() && it.flags.network } == true
        }

        HookTelemetry.safeHook(pkg, GROUP, "NetworkInterface.getInetAddresses") {
            XposedBridge.hookAllMethods(NetworkInterface::class.java, "getInetAddresses", object : XC_MethodHook() {
                override fun afterHookedMethod(param: MethodHookParam) {
                    if (!enabled()) return
                    val iface = param.thisObject as? NetworkInterface ?: return
                    if (HookGuardrails.shouldHideNetworkInterface(iface.name)) {
                        param.result = Collections.emptyEnumeration<InetAddress>()
                    }
                }
            })
        }

        HookTelemetry.safeHook(pkg, GROUP, "NetworkInterface.getInterfaceAddresses") {
            XposedBridge.hookAllMethods(NetworkInterface::class.java, "getInterfaceAddresses", object : XC_MethodHook() {
                override fun afterHookedMethod(param: MethodHookParam) {
                    if (!enabled()) return
                    val iface = param.thisObject as? NetworkInterface ?: return
                    if (HookGuardrails.shouldHideNetworkInterface(iface.name)) {
                        param.result = emptyList<InterfaceAddress>()
                    }
                }
            })
        }

        HookTelemetry.safeHook(pkg, GROUP, "NetworkCapabilities.hasTransport") {
            XposedBridge.hookAllMethods(NetworkCapabilities::class.java, "hasTransport", object : XC_MethodHook() {
                override fun afterHookedMethod(param: MethodHookParam) {
                    if (!enabled()) return
                    val transport = param.args.firstOrNull() as? Int ?: return
                    if (transport == NetworkCapabilities.TRANSPORT_VPN) {
                        param.result = false
                    }
                }
            })
        }
    }
}
