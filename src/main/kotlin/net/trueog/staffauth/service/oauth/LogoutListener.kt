package net.trueog.staffauth.service.oauth

import io.micronaut.context.event.ApplicationEventListener
import io.micronaut.security.authentication.Authentication
import io.micronaut.security.event.LogoutEvent
import jakarta.inject.Singleton
import kotlinx.coroutines.runBlocking

// The panel's logout also ends the person's Hydra sessions, not just the panel cookie
@Singleton
class LogoutListener(private val sessionRevocationService: SessionRevocationService) :
    ApplicationEventListener<LogoutEvent> {
    override fun onApplicationEvent(event: LogoutEvent) {
        val authentication = event.source as? Authentication ?: return
        val subject = authentication.attributes["sub"] as? String ?: return
        runBlocking { sessionRevocationService.revokeAll(subject) }
    }
}
