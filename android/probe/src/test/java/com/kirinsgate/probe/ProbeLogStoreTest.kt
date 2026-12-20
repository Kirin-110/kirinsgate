package com.kirinsgate.probe

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class ProbeLogStoreTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    @Test
    fun appendsReadsTailAndClearsJsonl() {
        val store = ProbeLogStore(tempFolder.root, maxEntries = 50, maxBytes = 64 * 1024)
        for (i in 1..5) {
            store.append("network_probe", 1000 + i, JSONObject().put("seq", i), "2026-12-20T12:00:0${i}Z")
        }

        val all = store.readAll()
        assertEquals(5, all.size)
        assertEquals(1001, all[0].pid)
        assertEquals(5, all[4].data.getInt("seq"))

        val tail = store.readTail(2)
        assertEquals(2, tail.size)
        assertEquals(4, tail[0].data.getInt("seq"))
        assertEquals(5, tail[1].data.getInt("seq"))

        val stats = store.stats()
        assertEquals(5, stats.entryCount)
        assertTrue(stats.fileBytes > 0L)
        assertTrue(stats.path.endsWith("probe-logs/probe.jsonl"))

        store.clear()
        assertEquals(0, store.readAll().size)
        assertEquals(0, store.stats().entryCount)
        assertEquals("", store.rawJsonl())
    }

    @Test
    fun enforcesMaxEntriesAndMaxBytesRotation() {
        val store = ProbeLogStore(tempFolder.root, maxEntries = 3, maxBytes = 1024 * 1024)
        for (i in 1..6) {
            store.append("tick", 200, JSONObject().put("i", i), "2026-12-20T12:00:0${i}Z")
        }
        val entries = store.readAll()
        assertEquals(3, entries.size)
        assertEquals(4, entries[0].data.getInt("i"))
        assertEquals(6, entries[2].data.getInt("i"))

        // Byte limit trimming keeps the newest entries within budget.
        val tinyStore = ProbeLogStore(tempFolder.newFolder("tiny"), maxEntries = 100, maxBytes = 250)
        for (i in 1..10) {
            tinyStore.append("payload", 300, JSONObject().put("msg", "x".repeat(60)).put("i", i))
        }
        val tinyAll = tinyStore.readAll()
        assertTrue("expected rotation under 250 bytes, got ${tinyAll.size} entries", tinyAll.size <= 3)
        assertEquals(10, tinyAll.last().data.getInt("i"))
    }
}
