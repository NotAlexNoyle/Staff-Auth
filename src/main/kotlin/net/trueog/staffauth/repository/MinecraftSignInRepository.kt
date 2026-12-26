package net.trueog.staffauth.repository

import io.micronaut.data.annotation.Query
import io.micronaut.data.model.query.builder.sql.Dialect
import io.micronaut.data.r2dbc.annotation.R2dbcRepository
import io.micronaut.data.repository.kotlin.CoroutineCrudRepository
import net.trueog.staffauth.entity.MinecraftSignIn
import java.time.Instant
import java.util.*

@R2dbcRepository(dialect = Dialect.POSTGRES)
abstract class MinecraftSignInRepository : CoroutineCrudRepository<MinecraftSignIn, UUID> {
    @Query("INSERT INTO minecraft_sign_ins (minecraft_uuid, ip, expires_at) VALUES (:minecraftUuid, :ip, :expiresAt) ON CONFLICT (minecraft_uuid) DO UPDATE SET ip = EXCLUDED.ip, expires_at = EXCLUDED.expires_at")
    abstract suspend fun upsert(minecraftUuid: UUID, ip: String, expiresAt: Instant): Long
}
