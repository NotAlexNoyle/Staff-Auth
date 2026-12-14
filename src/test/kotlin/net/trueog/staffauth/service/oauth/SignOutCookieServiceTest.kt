package net.trueog.staffauth.service.oauth

import io.micronaut.http.cookie.SameSite
import java.time.Duration
import java.time.Instant
import java.util.Optional
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

class SignOutCookieServiceTest {
    private val service = SignOutCookieService("test-client-secret")
    private val subject = "1350f9ec-62fc-4b71-b95c-e26a9edddc32"
    private val now = Instant.parse("2026-11-18T12:00:00Z")

    @Test
    fun `an issued cookie names its subject until it expires`() {
        val value = service.issue(subject, now).value
        assertEquals(subject, service.subjectOf(value, now))
        assertEquals(subject, service.subjectOf(value, now.plus(Duration.ofDays(89))))
        assertNull(service.subjectOf(value, now.plus(SignOutCookieService.LIFETIME)))
    }

    @Test
    fun `the cookie is HttpOnly, Secure, SameSite=Lax and lasts 90 days`() {
        val cookie = service.issue(subject, now)
        assertEquals(SignOutCookieService.COOKIE_NAME, cookie.name)
        assertTrue(cookie.isHttpOnly)
        assertTrue(cookie.isSecure)
        assertEquals(Optional.of(SameSite.Lax), cookie.sameSite)
        assertEquals("/", cookie.path)
        assertEquals(Duration.ofDays(90).seconds, cookie.maxAge)
        val cleared = service.cleared()
        assertEquals(0, cleared.maxAge)
        assertEquals("/", cleared.path)
    }

    @Test
    fun `a changed subject or expiry is refused`() {
        val (version, _, expiry, signature) = service.issue(subject, now).value.split('.')
        val other = "00000000-0000-4000-8000-000000000000"
        assertNull(service.subjectOf("$version.$other.$expiry.$signature", now))
        assertNull(service.subjectOf("$version.$subject.${expiry.toLong() + 1}.$signature", now))
        assertNull(service.subjectOf("v2.$subject.$expiry.$signature", now))
    }

    @Test
    fun `a cookie made with another key is refused`() {
        val value = SignOutCookieService("another-client-secret").issue(subject, now).value
        assertNull(service.subjectOf(value, now))
    }

    @Test
    fun `malformed values are refused`() {
        for (value in listOf(null, "", "v1", "v1.$subject", "v1.$subject.1.", "v1.$subject.x.y", "v1.a.b.c.d", "...."))
            assertNull(service.subjectOf(value, now), "value: $value")
    }

    @Test
    fun `only UUID subjects are issued`() {
        assertFailsWith<IllegalArgumentException> { service.issue("not.a.uuid", now) }
        assertFailsWith<IllegalArgumentException> { service.issue(subject.uppercase(), now) }
    }
}
