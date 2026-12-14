package net.trueog.staffauth.controller

import io.micronaut.http.HttpResponse
import io.micronaut.http.annotation.Controller
import io.micronaut.http.annotation.Get
import io.micronaut.security.annotation.Secured
import io.micronaut.security.authentication.Authentication
import io.micronaut.security.rules.SecurityRule
import net.trueog.staffauth.repository.UserRepository
import java.util.*

@Controller("/me")
@Secured(SecurityRule.IS_AUTHENTICATED)
class MeResource(private val userRepository: UserRepository) {
    // The panel's ID token outlives deactivation, deletion and role changes, so the account is looked up
    @Get
    suspend fun index(auth: Authentication): HttpResponse<Map<String, Any>> {
        val user = runCatching { UUID.fromString(auth.attributes["sub"] as? String) }.getOrNull()
            ?.let { userRepository.findByUuid(it) }
        if (user == null || user.deactivated || !user.isSetUp) return HttpResponse.unauthorized()
        return HttpResponse.ok(auth.attributes + ("roles" to listOf(user.role.name)))
    }
}
