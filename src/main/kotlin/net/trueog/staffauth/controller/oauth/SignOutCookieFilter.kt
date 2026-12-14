package net.trueog.staffauth.controller.oauth

import io.micronaut.http.HttpRequest
import io.micronaut.http.MutableHttpResponse
import io.micronaut.http.annotation.RequestFilter
import io.micronaut.http.annotation.ServerFilter
import io.micronaut.http.filter.FilterContinuation
import io.micronaut.scheduling.TaskExecutors
import io.micronaut.scheduling.annotation.ExecuteOn
import kotlinx.coroutines.runBlocking
import net.trueog.staffauth.service.oauth.SessionRevocationService
import net.trueog.staffauth.service.oauth.SignOutCookieService

// On /logout, also ends the sessions of whoever the sign-out cookie names, and clears it
@ServerFilter("/logout")
class SignOutCookieFilter(
    private val signOutCookieService: SignOutCookieService,
    private val sessionRevocationService: SessionRevocationService,
) {
    @RequestFilter
    @ExecuteOn(TaskExecutors.BLOCKING)
    fun signOutEverywhere(
        request: HttpRequest<*>,
        continuation: FilterContinuation<MutableHttpResponse<*>>,
    ): MutableHttpResponse<*> {
        val value = request.cookies.findCookie(SignOutCookieService.COOKIE_NAME).orElse(null)?.value
            ?: return continuation.proceed()
        signOutCookieService.subjectOf(value)?.let { runBlocking { sessionRevocationService.revokeAll(it) } }
        return continuation.proceed().cookie(signOutCookieService.cleared())
    }
}
