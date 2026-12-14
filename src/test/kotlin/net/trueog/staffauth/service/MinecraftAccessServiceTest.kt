package net.trueog.staffauth.service

import net.trueog.staffauth.entity.MinecraftSignIn
import net.trueog.staffauth.entity.User
import net.trueog.staffauth.model.Role
import java.time.Instant
import java.util.*
import kotlin.test.Test
import kotlin.test.assertEquals

class MinecraftAccessServiceTest {
    private val now = Instant.parse("2026-12-14T12:00:00Z")

    private fun user(deactivated: Boolean = false, setUp: Boolean = true) = User(
        "staff@invalid", Role.DEVELOPER, UUID.randomUUID(), if (setUp) "hash" else null, "secret", deactivated,
        uuid = UUID.randomUUID()
    )

    private fun signIn(user: User, expiresAt: Instant = now.plusSeconds(3600), minecraftUuid: UUID = user.minecraftUuid) =
        MinecraftSignIn(user.uuid!!, minecraftUuid, "203.0.113.7", expiresAt)

    private fun member(user: User, vararg signIns: MinecraftSignIn) =
        MinecraftAccessService.staffList(listOf(user), signIns.toList(), now).membersList.single()

    @Test
    fun `a signed-in user may join from that IP for the rest of the sign-in`() {
        val user = user()
        val member = member(user, signIn(user))
        assertEquals(user.minecraftUuid.toString(), member.uuid)
        assertEquals("203.0.113.7", member.ip)
        assertEquals(3600, member.secondsLeft)
    }

    @Test
    fun `users without a current sign-in are listed without an IP`() {
        val user = user()
        val other = user()
        assertEquals("", member(user).ip)
        assertEquals("", member(user, signIn(user, expiresAt = now)).ip)
        assertEquals("", member(user, signIn(other)).ip)
        val deactivated = user(deactivated = true)
        assertEquals("", member(deactivated, signIn(deactivated)).ip)
        val notSetUp = user(setUp = false)
        assertEquals("", member(notSetUp, signIn(notSetUp)).ip)
    }

    @Test
    fun `a sign-in does not follow the user to another Minecraft account`() {
        val user = user()
        assertEquals("", member(user, signIn(user, minecraftUuid = UUID.randomUUID())).ip)
    }
}
