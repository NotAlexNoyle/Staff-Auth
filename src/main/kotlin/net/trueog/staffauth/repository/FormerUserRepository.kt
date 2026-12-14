package net.trueog.staffauth.repository

import io.micronaut.data.model.query.builder.sql.Dialect
import io.micronaut.data.r2dbc.annotation.R2dbcRepository
import io.micronaut.data.repository.kotlin.CoroutineCrudRepository
import net.trueog.staffauth.entity.FormerUser
import java.util.*

@R2dbcRepository(dialect = Dialect.POSTGRES)
abstract class FormerUserRepository : CoroutineCrudRepository<FormerUser, UUID> {
    abstract suspend fun deleteByUuid(uuid: UUID): Long
}
