package com.kirinsgate.android.xposed

/**
 * Self-check sentinel hooked by [KirinsGateHookEntry] inside `com.kirinsgate.android`
 * to return `true` when the LSPosed module is active.
 */
object LSPosedStatus {
    @JvmStatic
    fun isActive(): Boolean = false
}
