package com.config.app

object ServerSelection {
    private fun valid(profile: ServerInfo): Boolean =
        profile.interfacePrivateKey.isNotEmpty() && profile.peerPublicKey.isNotEmpty() &&
            profile.peerEndpoint.isNotEmpty()

    fun forConnect(requested: ServerInfo, profiles: List<ServerInfo>,
                   config: AppVpnConfiguration, automatic: Boolean): ServerInfo {
        if (!automatic || !config.enabled) return requested
        return profiles.firstOrNull { it.id == config.serverId && valid(it) } ?: requested
    }

    fun forRestore(profiles: List<ServerInfo>, lastId: String): ServerInfo? =
        if (lastId.isNotEmpty()) profiles.firstOrNull { it.id == lastId && valid(it) }
        else profiles.firstOrNull { valid(it) }
}
