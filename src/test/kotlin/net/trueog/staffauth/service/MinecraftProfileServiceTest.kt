package net.trueog.staffauth.service

import io.micronaut.http.client.exceptions.HttpClientException
import kotlinx.coroutines.runBlocking
import net.trueog.staffauth.client.MinecraftClient
import net.trueog.staffauth.client.dto.MinecraftProfileDto
import java.util.*
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

class MinecraftProfileServiceTest {
    private val profile = MinecraftProfileDto("TheMonsterEric", "4ba97b5a716d4ef1bb4100171b598c21")

    private class FakeMojang(var profile: MinecraftProfileDto?) : MinecraftClient {
        var down = false
        override suspend fun getByUsername(username: String) = answer()
        override suspend fun getByUuid(uuid: UUID) = answer()
        private fun answer() = if (down) throw HttpClientException("The request is blocked") else profile
    }

    @Test
    fun `the last profile seen answers while Mojang cannot be reached`() = runBlocking {
        val mojang = FakeMojang(profile)
        val service = MinecraftProfileService(mojang) { true }
        assertEquals(profile, service.getByUsername("TheMonsterEric"))
        mojang.down = true
        assertEquals(profile, service.getByUuid(profile.uuid))
        assertEquals(profile, service.getByUsername("themonstereric"))
    }

    @Test
    fun `an account never seen still fails while Mojang cannot be reached`() = runBlocking {
        val service = MinecraftProfileService(FakeMojang(profile).apply { down = true }) { true }
        assertFailsWith<HttpClientException> { service.getByUuid(profile.uuid) }
        Unit
    }

    @Test
    fun `only Staff-Auth users' profiles are kept`() = runBlocking {
        val mojang = FakeMojang(profile)
        val service = MinecraftProfileService(mojang) { false }
        assertEquals(profile, service.getByUsername("TheMonsterEric"))
        mojang.down = true
        assertFailsWith<HttpClientException> { service.getByUuid(profile.uuid) }
        Unit
    }

    @Test
    fun `an account Mojang does not know is not looked up in what was seen`() = runBlocking {
        val mojang = FakeMojang(profile)
        val service = MinecraftProfileService(mojang) { true }
        service.getByUuid(profile.uuid)
        mojang.profile = null
        assertNull(service.getByUuid(profile.uuid))
    }
}
