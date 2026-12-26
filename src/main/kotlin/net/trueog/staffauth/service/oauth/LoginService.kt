package net.trueog.staffauth.service.oauth

import com.github.benmanes.caffeine.cache.Caffeine
import dev.samstevens.totp.code.CodeVerifier
import io.micronaut.context.annotation.Value
import io.micronaut.http.HttpStatus
import io.micronaut.http.exceptions.HttpStatusException
import jakarta.inject.Singleton
import net.trueog.staffauth.dto.login.LoginDataDto
import net.trueog.staffauth.exception.IncorrectTotpCodeException
import net.trueog.staffauth.exception.login.*
import net.trueog.staffauth.model.LoginStage
import net.trueog.staffauth.repository.UserRepository
import net.trueog.staffauth.service.Argon2idPasswordEncoderService
import net.trueog.staffauth.service.MinecraftAccessService
import net.trueog.staffauth.service.MinecraftProfileService
import org.slf4j.LoggerFactory
import proto.IpCheckerGrpcKt
import proto.ipCheckRequest
import sh.ory.hydra.ApiException
import sh.ory.hydra.api.OAuth2Api
import sh.ory.hydra.model.AcceptOAuth2LoginRequest
import sh.ory.hydra.model.OAuth2LoginRequest
import sh.ory.hydra.model.RejectOAuth2Request
import java.time.Duration
import java.time.Instant
import java.util.UUID
import java.util.concurrent.TimeUnit

@Singleton
class LoginService(
    private val oAuth2Api: OAuth2Api,
    private val userRepository: UserRepository,
    private val minecraftProfileService: MinecraftProfileService,
    private val passwordEncoderService: Argon2idPasswordEncoderService,
    private val ipCheckerStub: IpCheckerGrpcKt.IpCheckerCoroutineStub,
    private val codeVerifier: CodeVerifier,
    private val minecraftAccessService: MinecraftAccessService
) {
    val loginStageMap = Caffeine.newBuilder()
        .expireAfterWrite(Duration.ofMinutes(5))
        .build<String, LoginStage>()

    val totpRegex = "^\\d{6}$".toRegex()

    private val log = LoggerFactory.getLogger(LoginService::class.java)

    // Without "remember me", as long as the panel's own session (Hydra's 1 h ID token)
    private val shortRememberDuration: Duration = Duration.ofHours(1)

    @Value($$"${hydra.remember-duration}")
    lateinit var rememberDuration: Duration

    /** @return the login data, and the subject when the login was skipped (single sign-on) and so accepted */
    suspend fun loginData(loginChallenge: String): Pair<LoginDataDto, String?> = when (loginStageMap.getIfPresent(loginChallenge)) {
        is LoginStage.AwaitingMinecraftCheck -> LoginDataDto(false, null, "MINECRAFT_CHECK") to null
        is LoginStage.AwaitingTotp -> LoginDataDto(false, null, "TOTP") to null
        is LoginStage.AwaitingAccept -> LoginDataDto(false, null, "ACCEPT") to null
        null -> {
            try {
                val loginRequest = oAuth2Api.getOAuth2LoginRequest(loginChallenge)
                if (loginRequest.skip) {
                    val user = userRepository.findByMinecraftUuid(UUID.fromString(loginRequest.subject))
                    if (user == null || !user.isSetUp || user.deactivated) {
                        val response = oAuth2Api.rejectOAuth2LoginRequest(loginChallenge, RejectOAuth2Request())
                        throw UnrecoverableException(response.redirectTo)
                    }
                    val response = oAuth2Api.acceptOAuth2LoginRequest(
                        loginRequest.challenge,
                        AcceptOAuth2LoginRequest().subject(loginRequest.subject)
                    )
                    LoginDataDto(true, response.redirectTo, null) to loginRequest.subject
                } else {
                    LoginDataDto(false, null, "CREDENTIALS") to null
                }
            } catch (_: ApiException) {
                throw InvalidLoginChallengeException()
            }
        }
    }

    suspend fun usernamePassword(loginChallenge: String, username: String, password: String, ip: String) {
        val loginRequest =
            oAuth2Api.getOAuth2LoginRequest(loginChallenge) // Throws sh.ory.hydra.ApiException if invalid
        if (loginRequest.skip) throw HttpStatusException(
            HttpStatus.BAD_REQUEST,
            ""
        ) // This function shouldn't be called if login should be skipped

        loginStageMap.getIfPresent(loginChallenge)?.let {
            throw IncorrectLoginStageException(it)
        }

        val minecraftProfileDto =
            minecraftProfileService.getByUsername(username) ?: throw IncorrectUsernameOrPasswordException()

        val user =
            userRepository.findByMinecraftUuid(minecraftProfileDto.uuid) ?: throw IncorrectUsernameOrPasswordException()
        // Don't let user log in if the account is not yet set up, or is deactivated
        if (!user.isSetUp || user.deactivated) {
            throw IncorrectUsernameOrPasswordException()
        }
        val userId = user.id ?: throw IncorrectUsernameOrPasswordException()

        if (!passwordEncoderService.matches(password, user.passwordHash)) {
            throw IncorrectUsernameOrPasswordException()
        }

        loginStageMap.asMap().putIfAbsent(loginChallenge, LoginStage.AwaitingMinecraftCheck(userId, ip))?.let {
            throw IncorrectLoginStageException(it)
        }
    }

    suspend fun minecraftCheck(loginChallenge: String, ip: String): Boolean {
        val (loginStage, _) = validateRequest<LoginStage.AwaitingMinecraftCheck>(loginChallenge, ip, oAuth2Api)
        val user = userRepository.findById(loginStage.userId)
        if (user == null || user.deactivated) {
            val response = oAuth2Api.rejectOAuth2LoginRequest(loginChallenge, RejectOAuth2Request())
            throw UnrecoverableException(response.redirectTo)
        }
        val reply = ipCheckerStub.withDeadlineAfter(CHECK_DEADLINE_SECONDS, TimeUnit.SECONDS).checkIp(ipCheckRequest {
            this.uuid = user.minecraftUuid.toString()
        })
        val valid = reply.ip == ip
        if (valid) {
            loginStageMap.put(loginChallenge, LoginStage.AwaitingTotp(loginStage.userId, ip))
        }
        return valid
    }

    suspend fun totp(loginChallenge: String, code: String, ip: String) {
        val (loginStage, _) = validateRequest<LoginStage.AwaitingTotp>(loginChallenge, ip, oAuth2Api)

        if (!totpRegex.matches(code)) {
            throw IncorrectTotpCodeException()
        }

        val user = userRepository.findById(loginStage.userId)
        if (user == null || user.deactivated) {
            val response = oAuth2Api.rejectOAuth2LoginRequest(loginChallenge, RejectOAuth2Request())
            throw UnrecoverableException(response.redirectTo)
        }
        if (!codeVerifier.isValidCode(user.totpSecret, code)) {
            throw IncorrectTotpCodeException()
        }
        loginStageMap.put(loginChallenge, LoginStage.AwaitingAccept(loginStage.userId, ip))
    }

    /** @return where the browser goes next, and the subject who signed in */
    suspend fun accept(loginChallenge: String, rememberMe: Boolean, ip: String): Pair<String, String> {
        val (loginStage, loginRequest) = validateRequest<LoginStage.AwaitingAccept>(loginChallenge, ip, oAuth2Api)

        val user = userRepository.findById(loginStage.userId)
        if (user == null || user.deactivated) {
            val response = oAuth2Api.rejectOAuth2LoginRequest(loginChallenge, RejectOAuth2Request())
            throw UnrecoverableException(response.redirectTo)
        }

        val duration = if (rememberMe) rememberDuration else shortRememberDuration
        val acceptedFrom = Instant.now()
        val response = oAuth2Api.acceptOAuth2LoginRequest(
            loginRequest.challenge,
            // Always remember the login for single sign-on, briefly when unticked, never 0 (Hydra's default lifespan)
            AcceptOAuth2LoginRequest().subject(user.minecraftUuid.toString()).remember(true).rememberFor(duration.seconds)
        )
        loginStageMap.invalidate(loginChallenge)
        try {
            minecraftAccessService.signedIn(user, loginStage.ip, duration, acceptedFrom)
        } catch (e: Exception) {
            log.error("Could not record the Minecraft sign-in of {}", user.minecraftUuid, e)
        }
        return response.redirectTo to user.minecraftUuid.toString()
    }

    inline fun <reified T : LoginStage> validateRequest(
        loginChallenge: String,
        ip: String,
        oAuth2Api: OAuth2Api
    ): Pair<T, OAuth2LoginRequest> {
        val loginRequest =
            oAuth2Api.getOAuth2LoginRequest(loginChallenge) // Throws sh.ory.hydra.ApiException if invalid
        if (loginRequest.skip) throw HttpStatusException(
            HttpStatus.BAD_REQUEST,
            ""
        ) // This function shouldn't be called if login should be skipped

        val loginStage = loginStageMap.getIfPresent(loginChallenge) ?: throw InvalidLoginChallengeException()
        if (loginStage !is T) throw IncorrectLoginStageException(loginStage)
        if (loginStage.ip != ip) {
            val response = oAuth2Api.rejectOAuth2LoginRequest(loginChallenge, RejectOAuth2Request())
            throw DifferentIpException(response.redirectTo)
        }
        return Pair(loginStage, loginRequest)
    }

    companion object {
        // The plugin gives up after a minute; this only ends a call that would otherwise hang
        const val CHECK_DEADLINE_SECONDS = 70L
    }
}