package net.trueog.staffauth.entity

import io.micronaut.data.annotation.Id
import io.micronaut.data.annotation.MappedEntity
import java.time.Instant
import java.util.*

@MappedEntity("session_revocations")
data class SessionRevocation(@field:Id var uuid: UUID, var revokedAt: Instant)
