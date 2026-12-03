package com.config.app

import org.junit.Assert.*
import org.junit.Test

class ServerSelectionTest {
    private val first = ServerInfo("emb_0","Built-in",interfacePrivateKey="test-a",peerPublicKey="test-b",peerEndpoint="192.0.2.1:4500")
    private val second = first.copy(id="user_0",name="Manual",peerEndpoint="[2001:db8::2]:4500")
    private val profiles = listOf(first,second)
    private val app = AppVpnConfiguration(true,"INCLUDE",listOf("com.android.chrome"),first.id)
    @Test fun explicitSelectionOverridesOldAppServer() {
        assertEquals(second,ServerSelection.forConnect(second,profiles,app,false))
    }
    @Test fun automaticSelectionStillUsesConfiguredServer() {
        assertEquals(first,ServerSelection.forConnect(second,profiles,app,true))
    }
    @Test fun restoreUsesLastAndNeverSilentlySubstitutesMissingProfile() {
        assertEquals(second,ServerSelection.forRestore(profiles,second.id))
        assertNull(ServerSelection.forRestore(profiles,"missing"))
    }
}
