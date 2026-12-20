package com.kirinsgate.android.xposed

import android.location.Location
import android.location.LocationManager
import android.os.SystemClock
import com.kirinsgate.android.model.StealthProfile
import de.robv.android.xposed.XC_MethodHook
import de.robv.android.xposed.XposedBridge
import de.robv.android.xposed.callbacks.XC_LoadPackage
import java.util.function.Consumer

/**
 * Vector 3: Geolocation & GNSS spoofing.
 *
 * Hooks `android.location.Location` getters (covering both LocationManager and client-side
 * FusedLocationProviderClient without ever touching com.google.android.gms), clears mock flags,
 * spoofs `LocationManager.getLastKnownLocation` / `getCurrentLocation`, and suppresses raw GNSS/NMEA.
 */
object LocationHooks {
    private const val GROUP = "LocationHooks"

    fun install(lpparam: XC_LoadPackage.LoadPackageParam, pkg: String, reader: StealthConfigReader) {
        val coordsFor: () -> Pair<Double, Double>? = {
            val p: StealthProfile? = reader.current()?.takeIf { it.isValid() && it.flags.location }
            p?.let { HookGuardrails.deterministicJitter(pkg, it.lat, it.lon) }
        }

        val buildFakeLocation: (String) -> Location? = { provider ->
            coordsFor()?.let { (lat, lon) ->
                Location(provider.ifBlank { LocationManager.FUSED_PROVIDER }).apply {
                    latitude = lat
                    longitude = lon
                    accuracy = 18.5f
                    altitude = 25.0
                    time = System.currentTimeMillis()
                    elapsedRealtimeNanos = SystemClock.elapsedRealtimeNanos()
                }
            }
        }

        // 1. Spoof android.location.Location getters directly (covers GMS Fused client results too).
        HookTelemetry.safeHook(pkg, GROUP, "Location.getLatitude") {
            XposedBridge.hookAllMethods(Location::class.java, "getLatitude", object : XC_MethodHook() {
                override fun afterHookedMethod(param: MethodHookParam) {
                    coordsFor()?.let { (lat, _) -> param.result = lat }
                }
            })
        }

        HookTelemetry.safeHook(pkg, GROUP, "Location.getLongitude") {
            XposedBridge.hookAllMethods(Location::class.java, "getLongitude", object : XC_MethodHook() {
                override fun afterHookedMethod(param: MethodHookParam) {
                    coordsFor()?.let { (_, lon) -> param.result = lon }
                }
            })
        }

        HookTelemetry.safeHook(pkg, GROUP, "Location.isMock") {
            XposedBridge.hookAllMethods(Location::class.java, "isMock", object : XC_MethodHook() {
                override fun afterHookedMethod(param: MethodHookParam) {
                    if (coordsFor() != null) {
                        param.result = false
                    }
                }
            })
        }

        HookTelemetry.safeHook(pkg, GROUP, "Location.isFromMockProvider") {
            XposedBridge.hookAllMethods(Location::class.java, "isFromMockProvider", object : XC_MethodHook() {
                override fun afterHookedMethod(param: MethodHookParam) {
                    if (coordsFor() != null) {
                        param.result = false
                    }
                }
            })
        }

        // 2. Spoof LocationManager.getLastKnownLocation.
        HookTelemetry.safeHook(pkg, GROUP, "LocationManager.getLastKnownLocation") {
            XposedBridge.hookAllMethods(LocationManager::class.java, "getLastKnownLocation", object : XC_MethodHook() {
                override fun afterHookedMethod(param: MethodHookParam) {
                    val provider = (param.args.firstOrNull() as? String) ?: LocationManager.GPS_PROVIDER
                    buildFakeLocation(provider)?.let { param.result = it }
                }
            })
        }

        // 3. Intercept LocationManager.getCurrentLocation (API 30+) and deliver spoofed location.
        HookTelemetry.safeHook(pkg, GROUP, "LocationManager.getCurrentLocation") {
            XposedBridge.hookAllMethods(LocationManager::class.java, "getCurrentLocation", object : XC_MethodHook() {
                @Suppress("UNCHECKED_CAST")
                override fun beforeHookedMethod(param: MethodHookParam) {
                    val fake = buildFakeLocation(LocationManager.FUSED_PROVIDER) ?: return
                    val consumer = param.args.lastOrNull() as? Consumer<Location>
                    if (consumer != null) {
                        val executor = param.args.firstOrNull { it is java.util.concurrent.Executor } as? java.util.concurrent.Executor
                        if (executor != null) {
                            executor.execute { runCatching { consumer.accept(fake) } }
                        } else {
                            runCatching { consumer.accept(fake) }
                        }
                        param.result = null
                    }
                }
            })
        }

        // 4. Suppress raw GNSS satellite status and NMEA callbacks.
        HookTelemetry.safeHook(pkg, GROUP, "LocationManager.registerGnssStatusCallback") {
            XposedBridge.hookAllMethods(LocationManager::class.java, "registerGnssStatusCallback", object : XC_MethodHook() {
                override fun beforeHookedMethod(param: MethodHookParam) {
                    if (coordsFor() != null) {
                        param.result = true
                    }
                }
            })
        }

        HookTelemetry.safeHook(pkg, GROUP, "LocationManager.addNmeaListener") {
            XposedBridge.hookAllMethods(LocationManager::class.java, "addNmeaListener", object : XC_MethodHook() {
                override fun beforeHookedMethod(param: MethodHookParam) {
                    if (coordsFor() != null) {
                        param.result = true
                    }
                }
            })
        }
    }
}
