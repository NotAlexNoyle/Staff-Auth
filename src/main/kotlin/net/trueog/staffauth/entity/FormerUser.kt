package net.trueog.staffauth.entity

import io.micronaut.data.annotation.Id
import io.micronaut.data.annotation.MappedEntity
import java.util.*

// A deleted user's Staff-Auth UUID, kept so the same Minecraft account added again gets it back
@MappedEntity("former_users")
data class FormerUser(
    @field:Id
    var minecraftUuid: UUID,
    var uuid: UUID
)
