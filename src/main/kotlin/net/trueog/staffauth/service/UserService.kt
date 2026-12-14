package net.trueog.staffauth.service

import io.micronaut.security.authentication.Authentication
import jakarta.inject.Singleton
import kotlinx.coroutines.flow.map
import net.trueog.staffauth.dto.admin.CreateUserDto
import net.trueog.staffauth.dto.admin.UpdateUserDto
import net.trueog.staffauth.dto.admin.UserDto
import net.trueog.staffauth.entity.FormerUser
import net.trueog.staffauth.entity.User
import net.trueog.staffauth.exception.user.DeactivateSelfException
import net.trueog.staffauth.exception.user.DeleteSelfException
import net.trueog.staffauth.exception.user.DuplicateMinecraftUuidException
import net.trueog.staffauth.exception.user.InvalidMinecraftUuidException
import net.trueog.staffauth.repository.FormerUserRepository
import net.trueog.staffauth.repository.UserRepository
import net.trueog.staffauth.service.oauth.SessionRevocationService

@Singleton
class UserService(
    private val userRepository: UserRepository,
    private val formerUserRepository: FormerUserRepository,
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
        // Someone added again gets back the UUID apps know them by, unless another user somehow holds it
        val formerUuid = formerUserRepository.findById(createUserDto.minecraftUuid)?.uuid
            ?.takeIf { userRepository.findByUuid(it) == null }
        val user = userRepository.save(createUserDto.toEntity().copy(uuid = formerUuid))
        formerUserRepository.deleteById(createUserDto.minecraftUuid)
        minecraftAccessService.send()
        return UserDto.fromEntity(user, username)
    }

    suspend fun update(updateUserDto: UpdateUserDto, auth: Authentication): UserDto? {
        val user = userRepository.findById(updateUserDto.id) ?: return null
        if (updateUserDto.minecraftUuid != null && userRepository.findByMinecraftUuid(updateUserDto.minecraftUuid)
                ?.let { it.id != user.id } == true
        ) throw DuplicateMinecraftUuidException()
        if (user.uuid.toString() == auth.attributes["sub"]) {
            if (updateUserDto.deactivated == true || updateUserDto.role != user.role) {
                throw DeactivateSelfException()
            }
        }

        // A deleted user's Minecraft account is added again (which restores that identity), not moved onto someone else
        if (updateUserDto.minecraftUuid != null && updateUserDto.minecraftUuid != user.minecraftUuid &&
            formerUserRepository.existsById(updateUserDto.minecraftUuid)
        ) throw DuplicateMinecraftUuidException()

        if (updateUserDto.minecraftUuid != null) {
            minecraftProfileService.getByUuid(updateUserDto.minecraftUuid) ?: throw InvalidMinecraftUuidException()
        }

        var updatedUser = user.copy(
            email = updateUserDto.email ?: user.email,
            role = updateUserDto.role ?: user.role,
            minecraftUuid = updateUserDto.minecraftUuid ?: user.minecraftUuid,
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
        if (user.uuid.toString() == auth.attributes["sub"]) {
            throw DeleteSelfException()
        }
        revokeSessions(user)
        user.uuid?.let {
            formerUserRepository.deleteById(user.minecraftUuid)
            formerUserRepository.deleteByUuid(it) // one Minecraft account per identity, even after an interrupted create
            formerUserRepository.save(FormerUser(user.minecraftUuid, it))
        }
        val deleted = userRepository.deleteById(id)
        revokeSessions(user)
        return deleted
    }

    private suspend fun revokeSessions(user: User) = sessionRevocationService.revokeAll(user.uuid.toString())
}