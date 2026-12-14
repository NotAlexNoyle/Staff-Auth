package net.trueog.staffauth.service.oauth

import io.micronaut.context.annotation.Value
import io.micronaut.http.cookie.Cookie
import io.micronaut.http.cookie.SameSite
import jakarta.inject.Singleton
import java.nio.charset.StandardCharsets.UTF_8
import java.security.MessageDigest
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.UUID
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

// Names who signed in to this browser, so any app's sign-out can end their sessions; it cannot sign anyone in
@Singleton
class SignOutCookieService(
    @Value($$"${micronaut.security.oauth2.clients.staffauth.client-secret}") clientSecret: String,
) {
    private val key = SecretKeySpec(
        Mac.getInstance(ALGORITHM).apply { init(SecretKeySpec(clientSecret.toByteArray(UTF_8), ALGORITHM)) }
            .doFinal(KEY_LABEL.toByteArray(UTF_8)),
        ALGORITHM
    )

    fun issue(subject: String, now: Instant = Instant.now()): Cookie =
        cookie(encode(subject, now.plus(LIFETIME))).maxAge(LIFETIME)

    fun cleared(): Cookie = cookie("").maxAge(0)

    /** The subject a cookie value names, or null if the value is malformed, forged or expired. */
    fun subjectOf(value: String?, now: Instant = Instant.now()): String? {
        val parts = value?.split('.') ?: return null
        if (parts.size != 4 || parts[0] != VERSION) return null
        val (version, subject, expiry, signature) = parts
        val given = try {
            Base64.getUrlDecoder().decode(signature)
        } catch (_: IllegalArgumentException) {
            return null
        }
        if (!MessageDigest.isEqual(given, mac("$version.$subject.$expiry"))) return null
        val expiresAt = expiry.toLongOrNull() ?: return null
        if (now.epochSecond >= expiresAt) return null
        return subject.takeIf { isUuid(it) }
    }

    private fun encode(subject: String, expiresAt: Instant): String {
        require(isUuid(subject)) { "subject must be a UUID" }
        val payload = "$VERSION.$subject.${expiresAt.epochSecond}"
        return "$payload.${Base64.getUrlEncoder().withoutPadding().encodeToString(mac(payload))}"
    }

    private fun mac(payload: String): ByteArray =
        Mac.getInstance(ALGORITHM).apply { init(key) }.doFinal(payload.toByteArray(UTF_8))

    private fun isUuid(value: String) = try {
        UUID.fromString(value).toString() == value
    } catch (_: IllegalArgumentException) {
        false
    }

    // Lax: it arrives on the cross-site redirect from an app's sign-out; __Host- refuses cookies from sibling hosts
    private fun cookie(value: String): Cookie =
        Cookie.of(COOKIE_NAME, value).path("/").httpOnly(true).secure(true).sameSite(SameSite.Lax)

    companion object {
        const val COOKIE_NAME = "__Host-staffauth_signout"

        /** As long as an app session can last: Gitea's refresh and WeKan's access tokens live 90 days. */
        val LIFETIME: Duration = Duration.ofDays(90)

        private const val VERSION = "v1"
        private const val ALGORITHM = "HmacSHA256"
        private const val KEY_LABEL = "staff-auth sign-out cookie v1"
    }
}
