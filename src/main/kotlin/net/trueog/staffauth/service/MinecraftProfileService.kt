package net.trueog.staffauth.service

import io.micronaut.http.client.exceptions.HttpClientException
import jakarta.inject.Inject
import jakarta.inject.Singleton
import net.trueog.staffauth.client.MinecraftClient
import net.trueog.staffauth.client.dto.MinecraftProfileDto
import net.trueog.staffauth.repository.UserRepository
import java.util.*
import java.util.concurrent.ConcurrentHashMap

// Mojang's API sometimes refuses requests for a few seconds; users' last profiles are used meanwhile
@Singleton
class MinecraftProfileService(
    private val minecraftClient: MinecraftClient,
    private val isUser: suspend (UUID) -> Boolean
) {
    @Inject
    constructor(minecraftClient: MinecraftClient, userRepository: UserRepository) :
        this(minecraftClient, { userRepository.findByMinecraftUuid(it) != null })

    private val byUuid = ConcurrentHashMap<UUID, MinecraftProfileDto>()
    private val byUsername = ConcurrentHashMap<String, MinecraftProfileDto>()

    suspend fun getByUsername(username: String): MinecraftProfileDto? =
        lookUp({ minecraftClient.getByUsername(username) }) { byUsername[username.lowercase()] }

    suspend fun getByUuid(uuid: UUID): MinecraftProfileDto? =
        lookUp({ minecraftClient.getByUuid(uuid) }) { byUuid[uuid] }

    private suspend fun lookUp(
        ask: suspend () -> MinecraftProfileDto?,
        lastSeen: () -> MinecraftProfileDto?
    ): MinecraftProfileDto? = try {
        ask()?.also {
            if (isUser(it.uuid)) {
                byUuid[it.uuid] = it
                byUsername[it.name.lowercase()] = it
            }
        }
    } catch (e: HttpClientException) {
        lastSeen() ?: throw e
    }
}
