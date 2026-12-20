package com.kirinsgate.probe

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class FreezeMonitorLogicTest {

    @Test
    fun detectsFreezeGapAboveThresholdAndIgnoresNormalOneSecondTicks() {
        val detector = FreezeGapDetector(gapThresholdMs = 2500L)

        // Initial tick establishes baseline (never a gap).
        val t1 = detector.onTick(wallMs = 1_700_000_000_000L, elapsedMs = 10_000L)
        assertEquals(1L, t1.seq)
        assertFalse(t1.gapDetected)
        assertEquals(0L, t1.gapMs)

        // Normal 1s ticks (including slight scheduler jitter up to 2500ms) -> no false gap.
        val t2 = detector.onTick(wallMs = 1_700_000_001_005L, elapsedMs = 11_005L)
        assertEquals(2L, t2.seq)
        assertFalse(t2.gapDetected)
        assertEquals(1005L, t2.gapMs)

        val t3 = detector.onTick(wallMs = 1_700_000_003_505L, elapsedMs = 13_505L)
        assertFalse("exact 2500ms boundary must not trigger false gap", t3.gapDetected)
        assertEquals(2500L, t3.gapMs)

        // Simulated SIGSTOP freeze for 5.2s -> must trigger freeze_gap_detected!
        val t4 = detector.onTick(wallMs = 1_700_000_008_705L, elapsedMs = 18_705L)
        assertEquals(4L, t4.seq)
        assertTrue(t4.gapDetected)
        assertEquals(5200L, t4.gapMs)

        // Subsequent normal tick clears gap flag.
        val t5 = detector.onTick(wallMs = 1_700_000_009_710L, elapsedMs = 19_710L)
        assertFalse(t5.gapDetected)
        assertEquals(1005L, t5.gapMs)
    }
}
