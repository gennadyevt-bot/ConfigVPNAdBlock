package com.config.app

import org.junit.Assert.*
import org.junit.Test

class UserProfileSlotsTest {
    @Test fun sameKeyProfilesArePreservedAndSlotsAreUnique() {
        val profile = ServerInfo("user_1", "Manual", interfacePrivateKey = "test", peerEndpoint = "[2001:db8::2]:4500")
        val other = profile.copy(id = "user_3", name = "Backup", peerEndpoint = "192.0.2.1:443")
        val slots = UserProfileSlots.withEmptySlots(listOf(profile, other), setOf("emb_0"))
        assertEquals(listOf(profile, other), slots.take(2))
        assertEquals(5, slots.size)
        assertEquals(5, slots.map { it.id }.toSet().size)
    }

    @Test fun noTruncationOrReservedCollision() {
        val saved = (0..5).map { ServerInfo("user_$it", "Manual $it") }
        val profiles = UserProfileSlots.withEmptySlots(saved, setOf("emb_0"))
        assertEquals(saved, profiles)
        val collision = UserProfileSlots.withEmptySlots(listOf(saved[0].copy(id = "emb_0")), setOf("emb_0"))
        assertNotEquals("emb_0", collision.first().id)
        assertEquals(saved[0].name, collision.first().name)
    }
}
