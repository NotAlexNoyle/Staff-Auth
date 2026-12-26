package net.trueog.staffauth.service

import io.micronaut.security.authentication.Authentication
import jakarta.inject.Singleton
import kotlinx.coroutines.flow.map
import net.trueog.staffauth.dto.admin.CreateUserDto
import net.trueog.staffauth.dto.admin.UpdateUserDto
import net.trueog.staffauth.dto.admin.UserDto
import net.trueog.staffauth.entity.User
import net.trueog.staffauth.exception.user.DeactivateSelfException
import net.trueog.staffauth.exception.user.DeleteSelfException
import net.trueog.staffauth.exception.user.DuplicateMinecraftUuidException
import net.trueog.staffauth.exception.user.InvalidMinecraftUuidException
import net.trueog.staffauth.repository.UserRepository
import net.trueog.staffauth.service.oauth.SessionRevocationService

@Singleton
class UserService(
    private val userRepository: UserRepository,
    private val minecraftProfileService: MinecraftProfileService,
    private val sessionRevocationService: SessionRevocationService,
    private val minecraftAccessService: MinecraftAccessService
) {
    fun list() = userRepository.findAllOrderById().map {
        val username = minecraftProfileService.getByUuid(it.minecraftUuid)?.name
        UserDto.fromEntity(it, username)
    }

    suspend fun get(id: Long) = userRepository.findById(id)?.let {
        val username = minecraftProfileService.getByUuid(it.minecraftUuid)?.name
        UserDto.fromEntity(it, username)
    }

    suspend fun create(createUserDto: CreateUserDto): UserDto {
        if (userRepository.findByMinecraftUuid(createUserDto.minecraftUuid) != null) throw DuplicateMinecraftUuidException()
        val username =
            minecraftProfileService.getByUuid(createUserDto.minecraftUuid)?.name ?: throw InvalidMinecraftUuidException()
        val user = userRepository.save(createUserDto.toEntity())
        minecraftAccessService.send()
        return UserDto.fromEntity(user, username)
    }

    suspend fun update(updateUserDto: UpdateUserDto, auth: Authentication): UserDto? {
        val user = userRepository.findById(updateUserDto.id) ?: return null
        if (user.minecraftUuid.toString() == auth.attributes["sub"]) {
            if (updateUserDto.deactivated == true || updateUserDto.role != user.role) {
                throw DeactivateSelfException()
            }
        }

        var updatedUser = user.copy(
            email = updateUserDto.email ?: user.email,
            role = updateUserDto.role ?: user.role,
            deactivated = updateUserDto.deactivated ?: user.deactivated
        )

        val roleChanged = user.role != updatedUser.role
        val deactivate = !user.deactivated && updatedUser.deactivated
        // Revoke before the write so a Hydra failure aborts it, and after so nothing accepted in between survives
        if (roleChanged || deactivate) revokeSessions(updatedUser)
        updatedUser = userRepository.update(updatedUser)
        if (roleChanged || deactivate) revokeSessions(updatedUser) else minecraftAccessService.send()
        val username = minecraftProfileService.getByUuid(updatedUser.minecraftUuid)?.name
        return UserDto.fromEntity(updatedUser, username)
    }

    suspend fun delete(id: Long, auth: Authentication): Int {
        val user = userRepository.findById(id) ?: return 0
        if (user.minecraftUuid.toString() == auth.attributes["sub"]) {
            throw DeleteSelfException()
        }
        revokeSessions(user)
        val deleted = userRepository.deleteById(id)
        revokeSessions(user)
        return deleted
    }

    private suspend fun revokeSessions(user: User) = sessionRevocationService.revokeAll(user.minecraftUuid.toString())
}