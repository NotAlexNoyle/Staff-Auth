package net.trueog.staffauth.service

import io.grpc.StatusException
import io.micronaut.scheduling.annotation.Scheduled
import jakarta.inject.Singleton
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import net.trueog.staffauth.entity.MinecraftSignIn
import net.trueog.staffauth.entity.User
import net.trueog.staffauth.repository.MinecraftSignInRepository
import net.trueog.staffauth.repository.SessionRevocationRepository
import net.trueog.staffauth.repository.UserRepository
import org.slf4j.LoggerFactory
import proto.IpCheckerGrpcKt
import proto.StaffList
import proto.staffList
import proto.staffMember
import java.time.Duration
import java.time.Instant
import java.util.*
import java.util.concurrent.TimeUnit

// Staff may join the Minecraft server only from where they last signed in, until that sign-in expires
@Singleton
class MinecraftAccessService(
    private val userRepository: UserRepository,
    private val minecraftSignInRepository: MinecraftSignInRepository,
    private val sessionRevocationRepository: SessionRevocationRepository,
    private val ipCheckerStub: IpCheckerGrpcKt.IpCheckerCoroutineStub
) {
    private val log = LoggerFactory.getLogger(MinecraftAccessService::class.java)
    private val sending = Mutex()
    @Volatile
    private var reachable = true

    suspend fun signedIn(user: User, ip: String, duration: Duration, since: Instant) {
        val uuid = user.uuid!!
        minecraftSignInRepository.upsert(uuid, user.minecraftUuid, ip, Instant.now().plus(duration))
        // A revocation since the sign-in began ends it, also one that finished before it was recorded
        if (sessionRevocationRepository.findById(uuid)?.revokedAt?.let { it >= since } == true) {
            minecraftSignInRepository.deleteById(uuid)
        }
        send()
    }

    suspend fun signedOut(uuid: UUID) {
        minecraftSignInRepository.deleteById(uuid)
        send()
    }

    // Also covers plugin restarts and expired sign-ins
    @Scheduled(fixedDelay = "10s")
    fun sendRegularly() = runBlocking { send() }

    suspend fun send() = sending.withLock {
        val list = staffList(userRepository.findAll().toList(), minecraftSignInRepository.findAll().toList(), Instant.now())
        try {
            ipCheckerStub.withDeadlineAfter(10, TimeUnit.SECONDS).setStaff(list)
            if (!reachable) log.info("Sent the staff list to the Minecraft server again")
            reachable = true
        } catch (e: StatusException) {
            if (reachable) log.warn("Could not send the staff list to the Minecraft server: {}", e.status)
            reachable = false
        }
    }

    companion object {
        fun staffList(users: List<User>, signIns: List<MinecraftSignIn>, now: Instant): StaffList {
            val byUser = signIns.associateBy { it.uuid }
            return staffList {
                users.forEach { user ->
                    val signIn = byUser[user.uuid]?.takeIf {
                        user.isSetUp && !user.deactivated && it.minecraftUuid == user.minecraftUuid && it.expiresAt > now
                    }
                    members += staffMember {
                        uuid = user.minecraftUuid.toString()
                        if (signIn != null) {
                            ip = signIn.ip
                            secondsLeft = Duration.between(now, signIn.expiresAt).seconds
                        }
                    }
                }
            }
        }
    }
}
