package net.trueog.staffauth.entity

import io.micronaut.data.annotation.Id
import io.micronaut.data.annotation.MappedEntity
import java.time.Instant
import java.util.*

@MappedEntity("minecraft_sign_ins")
data class MinecraftSignIn(@field:Id var uuid: UUID, var minecraftUuid: UUID, var ip: String, var expiresAt: Instant)
