package net.trueog.staffauth.controller.oauth

import io.micronaut.http.HttpResponse
import io.micronaut.http.HttpStatus
import io.micronaut.http.annotation.*
import io.micronaut.security.annotation.Secured
import io.micronaut.security.rules.SecurityRule
import net.trueog.staffauth.dto.ErrorDto
import net.trueog.staffauth.dto.logout.LogoutDto
import net.trueog.staffauth.service.oauth.SessionRevocationService
import sh.ory.hydra.ApiException
import sh.ory.hydra.api.OAuth2Api

// Hydra's logout UI: ends all of the person's sessions, then accepts the logout challenge
@Controller("/logout-request")
@Secured(SecurityRule.IS_ANONYMOUS)
class LogoutRequestController(
    private val oAuth2Api: OAuth2Api,
    private val sessionRevocationService: SessionRevocationService
) {
    @Post
    suspend fun accept(@Body logoutDto: LogoutDto): String {
        val logoutRequest = oAuth2Api.getOAuth2LogoutRequest(logoutDto.logoutChallenge)
        logoutRequest.subject?.takeIf { it.isNotBlank() }?.let { sessionRevocationService.revokeAll(it) }
        return oAuth2Api.acceptOAuth2LogoutRequest(logoutDto.logoutChallenge).redirectTo
    }

    @Error(exception = ApiException::class)
    fun onHydraApiException(exception: ApiException): HttpResponse<ErrorDto> {
        return when (exception.code) {
            401, 404 -> HttpResponse.unauthorized<Unit>().body(ErrorDto.Default("INVALID_LOGOUT_CHALLENGE"))
            410 -> HttpResponse.unauthorized<Unit>().body(ErrorDto.Default("LOGOUT_REQUEST_USED"))
            else -> HttpResponse.status<Unit>(HttpStatus.valueOf(exception.code.takeIf { it != 0 } ?: 500))
                .body(ErrorDto.Default("HYDRA"))
        }
    }
}
