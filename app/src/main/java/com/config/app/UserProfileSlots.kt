package com.config.app

object UserProfileSlots {
    fun withEmptySlots(saved: List<ServerInfo>, reservedIds: Set<String>): List<ServerInfo> {
        val used = reservedIds.toMutableSet()
        var next = 0
        fun newId(): String {
            while ("user_$next" in used) next++
            return "user_${next++}".also { used.add(it) }
        }
        // Reserve all existing unique IDs before assigning replacements.
        val existing = saved.map { it.id }.toSet()
        used.addAll(existing)
        val seen = reservedIds.toMutableSet()
        val profiles = saved.map { profile ->
            if (profile.id.isNotEmpty() && seen.add(profile.id)) profile
            else profile.copy(id = newId())
        }.toMutableList()
        while (profiles.size < 5) {
            profiles.add(ServerInfo(id = newId(), name = "Empty Slot"))
        }
        return profiles
    }
}
