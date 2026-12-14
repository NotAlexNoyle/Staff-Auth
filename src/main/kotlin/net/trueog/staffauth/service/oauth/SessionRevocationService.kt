package net.trueog.staffauth.service.oauth

import jakarta.inject.Singleton
import sh.ory.hydra.api.OAuth2Api

// Ends a subject's sign-ins; the apps notice their revoked tokens and sign the person out
@Singleton
class SessionRevocationService(private val oAuth2Api: OAuth2Api) {
    /** Login sessions (single sign-on) and consent sessions (the apps' tokens). */
    fun revokeAll(subject: String) {
        oAuth2Api.revokeOAuth2LoginSessions(subject, null)
        oAuth2Api.revokeOAuth2ConsentSessions(subject, null, null, true)
    }
}
