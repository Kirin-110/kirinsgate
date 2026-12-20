package com.kirinsgate.android.xposed

import android.bluetooth.le.BluetoothLeScanner
import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XposedBridge
import de.robv.android.xposed.callbacks.XC_LoadPackage

/**
 * Vector 6: Bluetooth / BLE beacon scan suppression inside protected apps.
 */
object BluetoothHooks {
    private const val GROUP = "BluetoothHooks"

    fun install(lpparam: XC_LoadPackage.LoadPackageParam, pkg: String, reader: StealthConfigReader) {
        val enabled: () -> Boolean = {
            reader.current()?.let { it.isValid() && it.flags.bluetooth } == true
        }

        HookTelemetry.safeHook(pkg, GROUP, "BluetoothLeScanner.startScan") {
            XposedBridge.hookAllMethods(BluetoothLeScanner::class.java, "startScan", object : XC_MethodHook() {
                override fun beforeHookedMethod(param: MethodHookParam) {
                    if (enabled()) {
                        // Return 0 (success) for PendingIntent overloads, null for void overloads.
                        val m = param.method as? java.lang.reflect.Method
                        if (m != null && (m.returnType == Int::class.javaPrimitiveType || m.returnType == Int::class.javaObjectType)) {
                            param.result = 0
                        } else {
                            param.result = null
                        }
                    }
                }
            })
        }
    }
}
