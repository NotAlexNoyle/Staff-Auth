package net.trueog.staffauth.service.oauth

import io.micronaut.security.authentication.Authentication
import jakarta.inject.Singleton
import net.trueog.staffauth.repository.SessionRevocationRepository
import net.trueog.staffauth.service.MinecraftAccessService
import sh.ory.hydra.api.OAuth2Api
import java.time.Instant
import java.util.*

// Ends a subject's sign-ins; the apps notice their revoked tokens and sign the person out
@Singleton
class SessionRevocationService(
    private val oAuth2Api: OAuth2Api,
    private val sessionRevocationRepository: SessionRevocationRepository,
    private val minecraftAccessService: MinecraftAccessService
) {
    /** Login sessions (single sign-on) and consent sessions (the apps' tokens). */
    suspend fun revokeAll(subject: String) {
        try {
            oAuth2Api.revokeOAuth2LoginSessions(subject, null)
            oAuth2Api.revokeOAuth2ConsentSessions(subject, null, null, true)
        } finally {
            uuidOf(subject)?.let {
                sessionRevocationRepository.upsert(it, Instant.now())
                minecraftAccessService.signedOut(it)
            }
        }
    }

    // The panel's ID token outlives a revocation, so one issued before the last revocation is refused
    suspend fun isRevoked(auth: Authentication): Boolean {
        val uuid = uuidOf(auth.attributes["sub"] as? String) ?: return true
        val revokedAt = sessionRevocationRepository.findById(uuid)?.revokedAt ?: return false
        val issuedAt = (auth.attributes["iat"] as? Date)?.toInstant() ?: return true
        return issuedAt < revokedAt
    }

    private fun uuidOf(subject: String?) = runCatching { UUID.fromString(subject) }.getOrNull()
}
