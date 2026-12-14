package net.trueog.staffauth.repository

import io.micronaut.data.annotation.Query
import io.micronaut.data.model.query.builder.sql.Dialect
import io.micronaut.data.r2dbc.annotation.R2dbcRepository
import io.micronaut.data.repository.kotlin.CoroutineCrudRepository
import net.trueog.staffauth.entity.SessionRevocation
import java.time.Instant
import java.util.*

@R2dbcRepository(dialect = Dialect.POSTGRES)
abstract class SessionRevocationRepository : CoroutineCrudRepository<SessionRevocation, UUID> {
    @Query("INSERT INTO session_revocations (uuid, revoked_at) VALUES (:uuid, :revokedAt) ON CONFLICT (uuid) DO UPDATE SET revoked_at = GREATEST(session_revocations.revoked_at, EXCLUDED.revoked_at)")
    abstract suspend fun upsert(uuid: UUID, revokedAt: Instant): Long
}
