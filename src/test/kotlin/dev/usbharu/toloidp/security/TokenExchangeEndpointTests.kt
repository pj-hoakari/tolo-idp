package dev.usbharu.toloidp.security

import com.sun.net.httpserver.HttpServer
import dev.usbharu.toloidp.audit.AuditLogRepository
import dev.usbharu.toloidp.client.ClientPolicy
import dev.usbharu.toloidp.client.savePolicy
import dev.usbharu.toloidp.client.clearPolicy
import dev.usbharu.toloidp.client.ClientType
import dev.usbharu.toloidp.relation.EventMembership
import dev.usbharu.toloidp.relation.RelationMembershipCache
import dev.usbharu.toloidp.relation.RelationMembershipCacheId
import dev.usbharu.toloidp.relation.RelationMembershipCacheRepository
import dev.usbharu.toloidp.relation.TenantMembership
import dev.usbharu.toloidp.scope.IdpScopes
import dev.usbharu.toloidp.scope.RelationRole
import dev.usbharu.toloidp.user.IdpUserDetailsManager
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.CsvSource
import org.junit.jupiter.params.provider.NullSource
import org.junit.jupiter.params.provider.ValueSource
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc
import org.springframework.http.MediaType
import org.springframework.jdbc.core.simple.JdbcClient
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.core.authority.SimpleGrantedAuthority
import org.springframework.security.crypto.password.PasswordEncoder
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.ClientAuthenticationMethod
import org.springframework.security.oauth2.core.OAuth2AccessToken
import org.springframework.security.oauth2.jwt.JwtDecoder
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings
import org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic
import org.springframework.test.context.DynamicPropertyRegistry
import org.springframework.test.context.DynamicPropertySource
import org.springframework.test.web.servlet.MockMvc
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.content
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath
import org.springframework.test.web.servlet.result.MockMvcResultMatchers.status
import java.net.InetSocketAddress
import java.security.Principal
import java.time.Instant
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.hamcrest.Matchers.containsString
import org.hamcrest.Matchers.not
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

@SpringBootTest
@AutoConfigureMockMvc
class TokenExchangeEndpointTests(
    @Autowired private val userDetailsManager: dev.usbharu.toloidp.user.IdpUserDetailsManager,
    @Autowired private val mockMvc: MockMvc,
    @Autowired private val authorizationService: OAuth2AuthorizationService,
    @Autowired private val registeredClientRepository: RegisteredClientRepository,
    @Autowired private val passwordEncoder: PasswordEncoder,
    @Autowired private val cacheRepository: RelationMembershipCacheRepository,
    @Autowired private val auditLogRepository: AuditLogRepository,
    @Autowired private val jtiDenylistRepository: JtiDenylistRepository,
    @Autowired private val jdbcClient: JdbcClient,
    @Autowired private val jwtDecoder: JwtDecoder,
) {
    @BeforeEach
    fun setUp() {
        jdbcClient.sql("delete from oauth2_authorization").update()
        auditLogRepository.deleteAll()
        jtiDenylistRepository.deleteAll()
        cacheRepository.deleteAll()
        relationPaths.clear()
        relationEventRoles = """[{"event_id": "event-1", "role": "owner"}, {"event_id": "event-staff", "role": "staff"}]"""
        replaceClient123Policy()
        ensurePublicPolicyClient()
        ensureOtherConfidentialClient()
        ensureEdgePageClient()
        cacheRepository.save(
            RelationMembershipCache(
                cacheId = RelationMembershipCacheId("tenant-a", IdpUserDetailsManager.DEVELOPMENT_USER_ID),
                membership = TenantMembership(
                    tenantId = "tenant-a",
                    tenantRole = RelationRole.OWNER,
                    events = listOf(
                        EventMembership("event-1", RelationRole.OWNER),
                        EventMembership("event-staff", RelationRole.STAFF),
                    ),
                ),
                cachedAt = Instant.EPOCH,
                expiresAt = Instant.parse("2030-01-01T00:00:00Z"),
            ),
        )
    }

    @Test
    fun subjectCannotResolveToSameLoginNameInAnotherTenant() {
        val users = org.springframework.security.core.userdetails.User.withUsername("user-123")
            .password("{noop}other").roles("USER").build()
        // The tenant-a membership for user-123 already exists. A tenant-b subject must never use it.
        val manager = userDetailsManager
        manager.createUser("tenant-b", users)
        try {
            val other = manager.loadUserByUsername("tenant-b", "user-123")
            mockMvc.perform(tokenExchangeRequest(saveTenantAuthorization(subject = other.id)))
                .andExpect(status().isBadRequest)
                .andExpect(jsonPath("$.error").value("invalid_grant"))
            mockMvc.perform(tokenExchangeRequest(saveTenantAuthorization(subject = "user-123")))
                .andExpect(status().isBadRequest)
                .andExpect(jsonPath("$.error").value("invalid_grant"))
        } finally {
            manager.deleteUser("tenant-b", "user-123")
        }
    }

    @Test
    fun exchangesTenantAccessTokenUsingClientSecretPostAuthentication() {
        val subjectToken = saveTenantAuthorization()

        mockMvc.perform(tokenExchangeRequest(subjectToken, useClientSecretPost = true))
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.token_type").value("Bearer"))
            .andExpect(jsonPath("$.issued_token_type").value(ACCESS_TOKEN_TYPE))
            .andExpect(jsonPath("$.scope").value("events.read"))
    }

    @Test
    fun exchangesTenantAccessTokenForEventAccessJwtAndRecordsSuccessAudit() {
        val subjectToken = saveTenantAuthorization()

        val result = mockMvc.perform(tokenExchangeRequest(subjectToken))
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.token_type").value("Bearer"))
            .andExpect(jsonPath("$.issued_token_type").value(ACCESS_TOKEN_TYPE))
            .andExpect(jsonPath("$.scope").value("events.read"))
            .andReturn()

        val accessToken = Regex(""""access_token"\s*:\s*"([^"]+)"""")
            .find(result.response.contentAsString)
            ?.groupValues
            ?.get(1)
        assertNotNull(accessToken)
        val jwt = jwtDecoder.decode(accessToken)
        assertEquals(TOKEN_USE_EVENT_ACCESS, jwt.claims["token_use"])
        assertEquals("tenant-a", jwt.claims["tenant_id"])
        assertEquals("event-1", jwt.claims["event_id"])
        assertEquals("https://api.example.com/tenants/tenant-a/events/event-1", jwt.claims["resource"])
        val audience = requireNotNull(jwt.audience)
        assertEquals(1, audience.size)
        assertEquals(listOf("backend-api"), audience)
        assertEquals("events.read", jwt.claims["scope"])
        assertFalse(jwt.claims.containsKey("role"))
        assertFalse(jwt.claims.containsKey("tenant_role"))
        assertFalse(jwt.claims.containsKey("event_role"))

        val audit = latestAudit()
        assertEquals("success", audit["result"])
        assertEquals("client-123", audit["client_id"])
        assertEquals(dev.usbharu.toloidp.user.IdpUserDetailsManager.DEVELOPMENT_USER_ID, audit["subject"])
        assertEquals(TOKEN_USE_TENANT_ACCESS, audit["source_token_use"])
        assertEquals(TOKEN_USE_EVENT_ACCESS, audit["requested_token_use"])
        assertEquals("token_exchange", audit["event_type"])
        assertEquals("tenant-a", audit["tenant_id"])
        assertEquals("event-1", audit["event_id"])
        assertEquals("events.read", audit["issued_scope"])
        assertNotNull(audit["issued_jti"])
    }

    @Test
    fun exchangesTenantAccessTokenForPublicClientUsingClientIdOnly() {
        val subjectToken = saveTenantAuthorization(clientId = PUBLIC_POLICY_CLIENT_ID)

        val result = mockMvc.perform(
            tokenExchangeRequest(
                subjectToken = subjectToken,
                clientId = PUBLIC_POLICY_CLIENT_ID,
                clientSecret = null,
            ),
        )
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.token_type").value("Bearer"))
            .andExpect(jsonPath("$.issued_token_type").value(ACCESS_TOKEN_TYPE))
            .andExpect(jsonPath("$.scope").value("events.read"))
            .andReturn()

        val response = tools.jackson.databind.json.JsonMapper.builder().build().readTree(result.response.contentAsString)
        val jwt = jwtDecoder.decode(response["access_token"].asText())
        assertEquals(TOKEN_USE_EVENT_ACCESS, jwt.claims["token_use"])
        assertEquals(PUBLIC_POLICY_CLIENT_ID, jwt.claims["client_id"])
        assertEquals("tenant-a", jwt.claims["tenant_id"])
        assertEquals("event-1", jwt.claims["event_id"])
        assertEquals("events.read", jwt.claims["scope"])

        val audit = latestAudit()
        assertEquals("success", audit["result"])
        assertEquals(PUBLIC_POLICY_CLIENT_ID, audit["client_id"])
        assertEquals(TOKEN_USE_TENANT_ACCESS, audit["source_token_use"])
        assertEquals(TOKEN_USE_EVENT_ACCESS, audit["requested_token_use"])
        assertEquals("token_exchange", audit["event_type"])
        assertEquals("events.read", audit["issued_scope"])
        assertNotNull(audit["issued_jti"])
    }

    @Test
    fun rejectsPublicClientTokenExchangeOfSubjectTokenIssuedToAnotherClient() {
        val subjectToken = saveTenantAuthorization()

        mockMvc.perform(
            tokenExchangeRequest(
                subjectToken = subjectToken,
                clientId = PUBLIC_POLICY_CLIENT_ID,
                clientSecret = null,
            ),
        )
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_grant"))

        assertEquals("subject_token_client_mismatch", latestAudit()["failure_reason"])
    }

    @Test
    fun rejectsSubjectTokenIssuedToDifferentClient() {
        val subjectToken = saveTenantAuthorization()

        mockMvc.perform(
            tokenExchangeRequest(
                subjectToken = subjectToken,
                clientId = OTHER_CONFIDENTIAL_CLIENT_ID,
                clientSecret = OTHER_CONFIDENTIAL_CLIENT_SECRET,
            ),
        )
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_grant"))
            .andExpect(jsonPath("$.error_description").doesNotExist())

        assertEquals("subject_token_client_mismatch", latestAudit()["failure_reason"])
    }

    @Test
    fun rejectsAudienceOutsideClientPolicyAsInvalidTarget() {
        val subjectToken = saveTenantAuthorization()

        mockMvc.perform(tokenExchangeRequest(subjectToken = subjectToken, audience = "other-api"))
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_target"))

        assertEquals("audience_not_allowed", latestAudit()["failure_reason"])
    }

    @Test
    fun boundsOverlongAudienceInAuditAndStillReturnsInvalidTarget() {
        val subjectToken = saveTenantAuthorization()
        val audience = "a".repeat(300)

        mockMvc.perform(tokenExchangeRequest(subjectToken = subjectToken, audience = audience))
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_target"))

        assertEquals("audience_not_allowed", latestAudit()["failure_reason"])
        val row = auditLogRepository.findAll().maxBy { it.id ?: 0 }
        val storedAudience = assertNotNull(row.requestedAudience)
        assertEquals(200, storedAudience.length)
        assertTrue(storedAudience.endsWith("...[truncated]"))
        assertContains(row.payload, audience)
    }

    @Test
    fun rejectsMissingOrMultipleAudienceAsInvalidTarget() {
        val subjectToken = saveTenantAuthorization()

        mockMvc.perform(tokenExchangeRequest(subjectToken = subjectToken, audience = null))
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_target"))

        assertEquals("audience_not_allowed", latestAudit()["failure_reason"])

        mockMvc.perform(tokenExchangeRequest(subjectToken = subjectToken).param("audience", "other-api"))
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_target"))

        assertEquals("audience_not_allowed", latestAudit()["failure_reason"])
    }

    @Test
    fun rejectsInvalidEventResourceAsInvalidTarget() {
        val subjectToken = saveTenantAuthorization()

        mockMvc.perform(tokenExchangeRequest(subjectToken = subjectToken, resource = "https://api.example.com/tenants/tenant-a"))
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_target"))

        assertEquals("resource_invalid_format", latestAudit()["failure_reason"])
    }

    @Test
    fun rejectsMissingOrMultipleResourceAsInvalidTarget() {
        val subjectToken = saveTenantAuthorization()

        mockMvc.perform(tokenExchangeRequest(subjectToken = subjectToken, resource = null))
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_target"))

        assertEquals("resource_invalid_format", latestAudit()["failure_reason"])

        mockMvc.perform(
            tokenExchangeRequest(subjectToken = subjectToken)
                .param("resource", "https://api.example.com/tenants/tenant-a/events/event-2"),
        )
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_target"))

        assertEquals("resource_invalid_format", latestAudit()["failure_reason"])
    }

    @Test
    fun rejectsDisallowedResourceUriShapesAsInvalidTarget() {
        val subjectToken = saveTenantAuthorization()
        val rejectedResources = listOf(
            "http://api.example.com/tenants/tenant-a/events/event-1",
            "https://other.example.com/tenants/tenant-a/events/event-1",
            "https://user@api.example.com/tenants/tenant-a/events/event-1",
            "https://api.example.com/tenants/tenant-a/events/event-1?debug=true",
            "https://api.example.com/tenants/tenant-a/events/event-1#fragment",
        )

        rejectedResources.forEach { resource ->
            mockMvc.perform(tokenExchangeRequest(subjectToken = subjectToken, resource = resource))
                .andExpect(status().isBadRequest)
                .andExpect(jsonPath("$.error").value("invalid_target"))
                .andExpect(jsonPath("$.error_description").doesNotExist())
        }
    }

    @Test
    fun ignoresLegacyTenantAndEventParametersInTokenExchange() {
        val subjectToken = saveTenantAuthorization(tenantId = "tenant-b")

        mockMvc.perform(
            tokenExchangeRequest(subjectToken = subjectToken)
                .param("x_tenant_id", "tenant-a")
                .param("x_event_id", "event-1"),
        )
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_grant"))

        assertEquals("event_not_in_tenant", latestAudit()["failure_reason"])
    }

    @Test
    fun rejectsMissingOrBlankSubjectTokenAsInvalidRequest() {
        mockMvc.perform(tokenExchangeRequest(subjectToken = null))
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_request"))

        mockMvc.perform(tokenExchangeRequest(subjectToken = ""))
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_request"))
    }

    @Test
    fun rejectsMultipleSubjectTokenAndSubjectTokenTypeAsInvalidRequest() {
        val subjectToken = saveTenantAuthorization()

        mockMvc.perform(tokenExchangeRequest(subjectToken = subjectToken).param("subject_token", "second-token"))
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_request"))
            .andExpect(jsonPath("$.error_description").doesNotExist())

        mockMvc.perform(tokenExchangeRequest(subjectToken = subjectToken).param("subject_token_type", JWT_TOKEN_TYPE))
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_request"))
            .andExpect(jsonPath("$.error_description").doesNotExist())
    }

    @Test
    fun rejectsActorTokenParameterMismatchesAsInvalidRequest() {
        val subjectToken = saveTenantAuthorization()

        mockMvc.perform(tokenExchangeRequest(subjectToken = subjectToken).param("actor_token", "actor-token"))
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_request"))
            .andExpect(jsonPath("$.error_description").doesNotExist())

        mockMvc.perform(tokenExchangeRequest(subjectToken = subjectToken).param("actor_token_type", ACCESS_TOKEN_TYPE))
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_request"))
            .andExpect(jsonPath("$.error_description").doesNotExist())
    }

    @Test
    fun rejectsUnsupportedRequestedTokenTypeAsInvalidRequest() {
        val subjectToken = saveTenantAuthorization()

        mockMvc.perform(tokenExchangeRequest(subjectToken = subjectToken).param("requested_token_type", "urn:example:unsupported"))
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_request"))
            .andExpect(jsonPath("$.error_description").doesNotExist())
    }

    @Test
    fun rejectsMultipleScopeParametersAsInvalidRequest() {
        val subjectToken = saveTenantAuthorization()

        mockMvc.perform(tokenExchangeRequest(subjectToken = subjectToken).param("scope", "events.manage"))
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_request"))
            .andExpect(jsonPath("$.error_description").doesNotExist())
    }

    @Test
    fun rejectsScopeNotAllowedForClientAsInvalidScope() {
        val subjectToken = saveTenantAuthorization()

        mockMvc.perform(tokenExchangeRequest(subjectToken = subjectToken, scope = "admin.read"))
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_scope"))

        assertEquals("scope_not_allowed_for_client", latestAudit()["failure_reason"])
    }

    @Test
    fun rejectsOpenIdScopeOnEventAccessExchangeAsInvalidScope() {
        replaceClient123Policy(allowedScopes = setOf("openid", "tenant.read", "events.read", "events.manage"))
        val subjectToken = saveTenantAuthorization(scopes = setOf("openid", "tenant.read", "events.read"))

        mockMvc.perform(tokenExchangeRequest(subjectToken = subjectToken, scope = "openid events.read"))
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_scope"))

        assertEquals("scope_not_allowed_for_role", latestAudit()["failure_reason"])
    }

    @ParameterizedTest
    @CsvSource(
        "event-1, events.manage",
        "event-1, events.operate",
        "event-1, events.report",
        "event-1, events.read events.manage events.operate events.report",
        "event-staff, events.operate",
        "event-staff, events.report",
        "event-staff, events.manage",
        "event-staff, events.read events.manage events.operate events.report",
        "event-1, tenant.read tenant.write",
        "event-staff, tenant.read",
    )
    fun exchangesNewEventAndExistingTenantScopesWithoutShrinking(eventId: String, scope: String) {
        val subjectToken = saveTenantAuthorization()
        val result = mockMvc.perform(
            tokenExchangeRequest(subjectToken, resource = "https://api.example.com/tenants/tenant-a/events/$eventId", scope = scope),
        )
            .andExpect(status().isOk)
            .andReturn()
        val response = tools.jackson.databind.json.JsonMapper.builder().build().readTree(result.response.contentAsString)
        val jwt = jwtDecoder.decode(response["access_token"].asText())
        val expectedScopes = scope.split(' ').toSet()
        assertEquals(expectedScopes, response["scope"].asText().split(' ').toSet())
        assertEquals(expectedScopes, (jwt.claims["scope"] as String).split(' ').toSet())
        assertEquals(TOKEN_USE_EVENT_ACCESS, jwt.claims["token_use"])
        assertEquals(eventId, jwt.claims["event_id"])
        assertFalse(jwt.claims.containsKey("role"))
        assertFalse(jwt.claims.containsKey("tenant_role"))
        assertFalse(jwt.claims.containsKey("event_role"))
        assertEquals("success", latestAudit()["result"])
        assertEquals(expectedScopes, (latestAudit()["issued_scope"] as String).split(' ').toSet())
    }

    @Test
    fun rejectsTenantWriteForStaffEventMember() {
        val subjectToken = saveTenantAuthorization()
        mockMvc.perform(tokenExchangeRequest(subjectToken, resource = "https://api.example.com/tenants/tenant-a/events/event-staff", scope = "tenant.write"))
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_scope"))
        assertEquals("scope_not_allowed_for_role", latestAudit()["failure_reason"])
    }

    @Test
    fun exchangesWithoutScopeUsingRoleSubjectAndClientIntersection() {
        val subjectToken = saveTenantAuthorization(
            scopes = setOf("openid", "tenant.read", "tenant.write", "events.read", "events.manage"),
        )

        val result = mockMvc.perform(tokenExchangeRequest(subjectToken, scope = null))
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.scope").exists())
            .andReturn()

        val response = tools.jackson.databind.json.JsonMapper.builder().build().readTree(result.response.contentAsString)
        val jwt = jwtDecoder.decode(response["access_token"].asText())
        val expectedScopes = setOf("tenant.read", "tenant.write", "events.read", "events.manage")
        assertEquals(expectedScopes, response["scope"].asText().split(' ').toSet())
        assertEquals(expectedScopes, (jwt.claims["scope"] as String).split(' ').toSet())
        assertEquals(TOKEN_USE_EVENT_ACCESS, jwt.claims["token_use"])
        assertEquals("", latestAudit()["requested_scope"])
        assertEquals(expectedScopes, (latestAudit()["issued_scope"] as String).split(' ').toSet())
        assertEquals("success", latestAudit()["result"])
    }

    @Test
    fun exchangesWithoutScopeDropsScopesNotAllowedForEventRole() {
        val subjectToken = saveTenantAuthorization(
            scopes = setOf("tenant.read", "tenant.write", "events.read", "events.report"),
        )

        val result = mockMvc.perform(
            tokenExchangeRequest(
                subjectToken,
                resource = "https://api.example.com/tenants/tenant-a/events/event-staff",
                scope = null,
            ),
        )
            .andExpect(status().isOk)
            .andReturn()

        val response = tools.jackson.databind.json.JsonMapper.builder().build().readTree(result.response.contentAsString)
        val jwt = jwtDecoder.decode(response["access_token"].asText())
        assertEquals(
            setOf("tenant.read", "events.read", "events.report"),
            (jwt.claims["scope"] as String).split(' ').toSet(),
        )
        assertEquals("success", latestAudit()["result"])
    }

    @Test
    fun exchangesWithoutScopeUsesClientScopeCeiling() {
        replaceClient123Policy(allowedScopes = setOf("events.read", "events.operate"))
        val subjectToken = saveTenantAuthorization(
            scopes = setOf("tenant.read", "events.read", "events.operate", "events.report"),
        )

        val result = mockMvc.perform(tokenExchangeRequest(subjectToken, scope = null))
            .andExpect(status().isOk)
            .andReturn()

        val response = tools.jackson.databind.json.JsonMapper.builder().build().readTree(result.response.contentAsString)
        val jwt = jwtDecoder.decode(response["access_token"].asText())
        assertEquals(
            setOf("events.read", "events.operate"),
            (jwt.claims["scope"] as String).split(' ').toSet(),
        )
        assertEquals("success", latestAudit()["result"])
    }

    @Test
    fun exchangesWithoutScopeDropsTenantJoinAndLegacyScopes() {
        val subjectToken = saveTenantAuthorization(
            scopes = setOf("tenant.join", "events.write", "events.read"),
        )

        val result = mockMvc.perform(tokenExchangeRequest(subjectToken, scope = null))
            .andExpect(status().isOk)
            .andReturn()

        val response = tools.jackson.databind.json.JsonMapper.builder().build().readTree(result.response.contentAsString)
        val jwt = jwtDecoder.decode(response["access_token"].asText())
        assertEquals("events.read", jwt.claims["scope"])
        assertEquals("success", latestAudit()["result"])
    }

    @Test
    fun treatsEmptyScopeParameterAsOmittedScope() {
        val subjectToken = saveTenantAuthorization(scopes = setOf("events.read"))

        mockMvc.perform(tokenExchangeRequest(subjectToken, scope = ""))
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.scope").value("events.read"))

        assertEquals("", latestAudit()["requested_scope"])
        assertEquals("events.read", latestAudit()["issued_scope"])
    }

    @Test
    fun rejectsWithoutScopeWhenIntersectionIsEmpty() {
        val subjectToken = saveTenantAuthorization(scopes = setOf("openid"))

        mockMvc.perform(tokenExchangeRequest(subjectToken, scope = null))
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_scope"))
            .andExpect(jsonPath("$.error_description").doesNotExist())

        assertEquals("scope_default_empty", latestAudit()["failure_reason"])
        assertEquals("failure", latestAudit()["result"])
        assertEquals("", latestAudit()["requested_scope"])
        assertEquals("", latestAudit()["issued_scope"])
    }

    @ParameterizedTest
    @ValueSource(strings = ["events.manage", "events.operate", "events.report"])
    fun rejectsNewScopeOutsideClientPolicy(scope: String) {
        replaceClient123Policy(allowedScopes = IdpScopes.SUPPORTED - scope)
        val subjectToken = saveTenantAuthorization()
        mockMvc.perform(tokenExchangeRequest(subjectToken, scope = "events.read $scope"))
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_scope"))
        assertEquals("scope_not_allowed_for_client", latestAudit()["failure_reason"])
        assertEquals("failure", latestAudit()["result"])
        assertEquals("", latestAudit()["issued_scope"])
    }

    @ParameterizedTest
    @ValueSource(strings = ["events.manage", "events.operate", "events.report"])
    fun rejectsNewScopeMissingFromSubjectWithoutConvertingLegacyScope(scope: String) {
        val subjectToken = saveTenantAuthorization(scopes = setOf("events.read", "events.write"))
        mockMvc.perform(tokenExchangeRequest(subjectToken, scope = scope))
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_grant"))
        assertEquals("scope_exceeds_subject_token", latestAudit()["failure_reason"])
    }

    @ParameterizedTest
    @ValueSource(strings = ["tenant.join", "tenant.join events.read"])
    fun rejectsTenantJoinOnTokenExchangeAsInvalidScope(scope: String) {
        val subjectToken = saveTenantAuthorization(scopes = setOf("tenant.join"))
        mockMvc.perform(tokenExchangeRequest(subjectToken, scope = scope))
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_scope"))
            .andExpect(jsonPath("$.error_description").doesNotExist())
        assertEquals("scope_not_allowed_for_token_use", latestAudit()["failure_reason"])
        assertEquals("failure", latestAudit()["result"])
        assertEquals("", latestAudit()["issued_scope"])
    }

    @Test
    fun tenantJoinOnlySubjectCannotBeExchangedForEventScopes() {
        val subjectToken = saveTenantAuthorization(scopes = setOf("tenant.join"))
        mockMvc.perform(tokenExchangeRequest(subjectToken))
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_grant"))
        assertEquals("scope_exceeds_subject_token", latestAudit()["failure_reason"])
    }

    @ParameterizedTest
    @ValueSource(strings = ["events.write", "events.read"])
    fun rejectsLegacyScopeEvenWhenClientStillAllowsIt(subjectScope: String) {
        val existing = registeredClientRepository.findByClientId("client-123")!!
        registeredClientRepository.save(RegisteredClient.from(existing).scope("events.write").build())
        try {
            replaceClient123Policy(allowedScopes = IdpScopes.SUPPORTED + "events.write")
            val subjectToken = saveTenantAuthorization(scopes = setOf(subjectScope))
            mockMvc.perform(tokenExchangeRequest(subjectToken, scope = "events.write"))
                .andExpect(status().isBadRequest)
                .andExpect(jsonPath("$.error").value("invalid_scope"))
            assertEquals("scope_not_allowed_for_role", latestAudit()["failure_reason"])
        } finally {
            registeredClientRepository.save(existing)
        }
    }

    @Test
    fun rejectsClientPolicyWithoutTokenExchangeGrant() {
        val subjectToken = saveTenantAuthorization()
        replaceClient123Policy(allowedGrantTypes = setOf(AuthorizationGrantType.AUTHORIZATION_CODE.value))

        mockMvc.perform(tokenExchangeRequest(subjectToken = subjectToken))
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_grant"))
            .andExpect(jsonPath("$.error_description").doesNotExist())

        assertEquals("invalid_token_use_transition", latestAudit()["failure_reason"])
    }

    @Test
    fun rejectsClientPolicyWithoutTenantToEventTransition() {
        val subjectToken = saveTenantAuthorization()
        replaceClient123Policy(allowedTransitions = emptySet())

        mockMvc.perform(tokenExchangeRequest(subjectToken = subjectToken))
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_grant"))
            .andExpect(jsonPath("$.error_description").doesNotExist())

        assertEquals("invalid_token_use_transition", latestAudit()["failure_reason"])
    }

    @Test
    fun rejectsEventTokenAsSubjectAsInvalidGrant() {
        val subjectToken = saveTenantAuthorization(tokenUse = TOKEN_USE_EVENT_ACCESS)

        mockMvc.perform(tokenExchangeRequest(subjectToken))
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_grant"))

        assertEquals("invalid_token_use_transition", latestAudit()["failure_reason"])
    }

    @Test
    fun rejectsSubjectTokenWithoutSubjectClaim() {
        val subjectToken = saveTenantAuthorization(subject = null)

        mockMvc.perform(tokenExchangeRequest(subjectToken))
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_grant"))
            .andExpect(jsonPath("$.error_description").doesNotExist())

        assertEquals("subject_token_invalid_claims", latestAudit()["failure_reason"])
    }

    @Test
    fun rejectsTenantMismatchAsInvalidGrant() {
        val subjectToken = saveTenantAuthorization(tenantId = "tenant-b")

        mockMvc.perform(tokenExchangeRequest(subjectToken))
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_grant"))

        assertEquals("event_not_in_tenant", latestAudit()["failure_reason"])
    }

    @Test
    fun rejectsDeniedSubjectTokenAsInvalidGrant() {
        val subjectToken = saveTenantAuthorization(jti = "denied-jti")
        jtiDenylistRepository.save(
            JtiDenylistEntry("denied-jti", Instant.parse("2030-01-01T00:00:00Z"))
                .apply { isNewEntity = true },
        )

        mockMvc.perform(tokenExchangeRequest(subjectToken))
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_grant"))

        assertEquals("token_revoked", latestAudit()["failure_reason"])
    }

    @Test
    fun rejectsSubjectTokenWithoutJtiClaim() {
        val subjectToken = saveTenantAuthorization(jti = null)

        mockMvc.perform(tokenExchangeRequest(subjectToken))
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_grant"))
            .andExpect(jsonPath("$.error_description").doesNotExist())

        assertEquals("subject_token_invalid_claims", latestAudit()["failure_reason"])
    }

    @Test
    fun rejectsSubjectTokenWithMultipleAudiences() {
        val subjectToken = saveTenantAuthorization(subjectAudience = listOf("backend-api", "other-api"))

        mockMvc.perform(tokenExchangeRequest(subjectToken))
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_grant"))
            .andExpect(jsonPath("$.error_description").doesNotExist())

        assertEquals("subject_token_invalid_claims", latestAudit()["failure_reason"])
    }

    @Test
    fun rejectsSubjectTokenAudienceMismatch() {
        val subjectToken = saveTenantAuthorization(subjectAudience = listOf("other-api"))

        mockMvc.perform(tokenExchangeRequest(subjectToken))
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_grant"))
            .andExpect(jsonPath("$.error_description").doesNotExist())

        assertEquals("subject_token_audience_mismatch", latestAudit()["failure_reason"])
    }

    @Test
    fun rejectsSubjectTokenWithoutResourceClaim() {
        val subjectToken = saveTenantAuthorization(subjectResource = null)

        mockMvc.perform(tokenExchangeRequest(subjectToken))
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_grant"))
            .andExpect(jsonPath("$.error_description").doesNotExist())

        assertEquals("subject_token_invalid_claims", latestAudit()["failure_reason"])
    }

    @Test
    fun rejectsSubjectTokenResourceTenantMismatch() {
        val subjectToken = saveTenantAuthorization(subjectResource = "https://api.example.com/tenants/tenant-b")

        mockMvc.perform(tokenExchangeRequest(subjectToken))
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_grant"))
            .andExpect(jsonPath("$.error_description").doesNotExist())

        assertEquals("subject_token_invalid_claims", latestAudit()["failure_reason"])
    }

    @Test
    fun rejectsMissingEventMembershipAsInvalidGrantWithoutLeakingDetailsInErrorCode() {
        val subjectToken = saveTenantAuthorization()

        mockMvc.perform(
            tokenExchangeRequest(
                subjectToken = subjectToken,
                resource = "https://api.example.com/tenants/tenant-a/events/event-missing",
            ),
        )
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_grant"))
            .andExpect(jsonPath("$.error_description").doesNotExist())

        assertEquals("user_not_event_member", latestAudit()["failure_reason"])
    }

    @Test
    fun exchangesForEventAddedUpstreamAfterMembershipWasCached() {
        relationEventRoles = """[{"event_id": "event-1", "role": "owner"}, {"event_id": "event-new", "role": "owner"}]"""
        val subjectToken = saveTenantAuthorization()

        mockMvc.perform(
            tokenExchangeRequest(
                subjectToken = subjectToken,
                resource = "https://api.example.com/tenants/tenant-a/events/event-new",
                scope = "events.manage",
            ),
        )
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.scope").value("events.manage"))

        assertEquals(listOf("/tenants/tenant-a/users/${IdpUserDetailsManager.DEVELOPMENT_USER_ID}/memberships"), relationPaths)
    }

    @Test
    fun missingEventIsRefetchedExactlyOnceBeforeDenial() {
        val subjectToken = saveTenantAuthorization()

        mockMvc.perform(
            tokenExchangeRequest(
                subjectToken = subjectToken,
                resource = "https://api.example.com/tenants/tenant-a/events/event-missing",
            ),
        )
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_grant"))

        assertEquals(listOf("/tenants/tenant-a/users/${IdpUserDetailsManager.DEVELOPMENT_USER_ID}/memberships"), relationPaths)
        assertEquals("user_not_event_member", latestAudit()["failure_reason"])
    }

    @Test
    fun failureResponseDoesNotLeakSubjectTokenOrClientSecret() {
        val subjectToken = saveTenantAuthorization()

        mockMvc.perform(tokenExchangeRequest(subjectToken = subjectToken, resource = "https://api.example.com/tenants/tenant-a/events/event-missing"))
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_grant"))
            .andExpect(jsonPath("$.error_description").doesNotExist())
            .andExpect(content().string(not(containsString(subjectToken))))
            .andExpect(content().string(not(containsString("secret"))))
    }

    @Test
    fun rejectsUnsupportedSubjectTokenTypeAsInvalidRequest() {
        val subjectToken = saveTenantAuthorization()

        mockMvc.perform(
            tokenExchangeRequest(subjectToken = subjectToken)
                .param("subject_token_type", "urn:example:unsupported"),
        )
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_request"))
    }

    @Test
    fun rejectsJwtSubjectTokenTypeAsInvalidRequest() {
        val subjectToken = saveTenantAuthorization()

        mockMvc.perform(tokenExchangeRequest(subjectToken = subjectToken, subjectTokenType = JWT_TOKEN_TYPE))
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_request"))

        assertEquals("subject_token_type", latestAudit()["failure_reason"])
    }

    @Test
    fun observationPageTokenExchangeAddsEdgeDeviceIdClaim() {
        val subjectToken = saveTenantAuthorization(clientId = EDGE_PAGE_CLIENT_ID)

        val result = mockMvc.perform(
            tokenExchangeRequest(
                subjectToken = subjectToken,
                clientId = EDGE_PAGE_CLIENT_ID,
                clientSecret = EDGE_PAGE_CLIENT_SECRET,
                scope = IdpScopes.EVENTS_REPORT,
                edgeDeviceId = "0123456789abcdef",
            ),
        )
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.scope").value("events.report"))
            .andReturn()
        val response = tools.jackson.databind.json.JsonMapper.builder().build().readTree(result.response.contentAsString)
        val jwt = jwtDecoder.decode(response["access_token"].asText())
        assertEquals("0123456789abcdef", jwt.claims["edge_device_id"])
        assertEquals("edge-page", jwt.claims["client_id"])
        assertEquals("events.report", jwt.claims["scope"])
        assertEquals(TOKEN_USE_EVENT_ACCESS, jwt.claims["token_use"])
    }

    @ParameterizedTest
    @NullSource
    @ValueSource(strings = ["0123456789abcdef"])
    fun connectionClientExchangesItsOwnTenantAccessForEventsReadEventAccess(edgeDeviceId: String?) {
        val subjectToken = saveTenantAuthorization(
            clientId = CONNECTION_CLIENT_ID,
            scopes = setOf("openid", "events.read"),
        )

        val result = mockMvc.perform(
            tokenExchangeRequest(
                subjectToken = subjectToken,
                clientId = CONNECTION_CLIENT_ID,
                clientSecret = CONNECTION_CLIENT_SECRET,
                edgeDeviceId = edgeDeviceId,
            ),
        )
            .andExpect(status().isOk)
            .andExpect(jsonPath("$.scope").value("events.read"))
            .andReturn()
        val response = tools.jackson.databind.json.JsonMapper.builder().build().readTree(result.response.contentAsString)
        val jwt = jwtDecoder.decode(response["access_token"].asText())
        assertEquals("observation-connection", jwt.claims["client_id"])
        assertEquals(TOKEN_USE_EVENT_ACCESS, jwt.claims["token_use"])
        assertEquals("tenant-a", jwt.claims["tenant_id"])
        assertEquals("event-1", jwt.claims["event_id"])
        assertEquals("events.read", jwt.claims["scope"])
        if (edgeDeviceId == null) {
            assertFalse(jwt.claims.containsKey("edge_device_id"))
        } else {
            assertEquals(edgeDeviceId, jwt.claims["edge_device_id"])
        }
        assertEquals("success", latestAudit()["result"])
    }

    @Test
    fun edgeDeviceIdIsRejectedForOtherClients() {
        val subjectToken = saveTenantAuthorization()
        mockMvc.perform(tokenExchangeRequest(subjectToken, edgeDeviceId = "0123456789abcdef"))
            .andExpect(status().isBadRequest)
            .andExpect(jsonPath("$.error").value("invalid_request"))
        assertEquals("edge_device_id_not_allowed", latestAudit()["failure_reason"])
        assertEquals("failure", latestAudit()["result"])
    }

    @ParameterizedTest
    @ValueSource(strings = ["", "0123456789ABCDEF", "0123456789abcdeg", "0123456789abcde", "0123456789abcdef0", " 0123456789abcdef", "0123456789abcdef ", "０１２３４５６７８９abcdef"])
    fun edgeDeviceIdIsRejectedForInvalidValues(edgeDeviceId: String) {
        for ((clientId, clientSecret) in listOf(
            EDGE_PAGE_CLIENT_ID to EDGE_PAGE_CLIENT_SECRET,
            CONNECTION_CLIENT_ID to CONNECTION_CLIENT_SECRET,
        )) {
            val subjectToken = saveTenantAuthorization(clientId = clientId)
            mockMvc.perform(
                tokenExchangeRequest(
                    subjectToken = subjectToken,
                    clientId = clientId,
                    clientSecret = clientSecret,
                    edgeDeviceId = edgeDeviceId,
                ),
            )
                .andExpect(status().isBadRequest)
                .andExpect(jsonPath("$.error").value("invalid_request"))
                .andExpect(jsonPath("$.error_description").doesNotExist())
            assertEquals("edge_device_id_invalid", latestAudit()["failure_reason"])
            assertEquals("failure", latestAudit()["result"])
        }
    }

    private fun tokenExchangeRequest(
        subjectToken: String?,
        clientId: String = "client-123",
        clientSecret: String? = "secret",
        subjectTokenType: String = ACCESS_TOKEN_TYPE,
        audience: String? = "backend-api",
        resource: String? = "https://api.example.com/tenants/tenant-a/events/event-1",
        scope: String? = "events.read",
        useClientSecretPost: Boolean = false,
        edgeDeviceId: String? = null,
    ) =
        post("/oauth2/token")
            .apply {
                if (clientSecret == null) {
                    contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    param("client_id", clientId)
                } else if (useClientSecretPost) {
                    contentType(MediaType.APPLICATION_FORM_URLENCODED)
                    param("client_id", clientId)
                    param("client_secret", clientSecret)
                } else {
                    with(httpBasic(clientId, clientSecret))
                    contentType(MediaType.APPLICATION_FORM_URLENCODED)
                }
            }
            .param("grant_type", AuthorizationGrantType.TOKEN_EXCHANGE.value)
            .param("subject_token_type", subjectTokenType)
            .apply {
                if (subjectToken != null) {
                    param("subject_token", subjectToken)
                }
                if (audience != null) {
                    param("audience", audience)
                }
                if (resource != null) {
                    param("resource", resource)
                }
                if (scope != null) {
                    param("scope", scope)
                }
                if (edgeDeviceId != null) {
                    param("edge_device_id", edgeDeviceId)
                }
            }

    private fun saveTenantAuthorization(
        tokenUse: String = TOKEN_USE_TENANT_ACCESS,
        subject: String? = dev.usbharu.toloidp.user.IdpUserDetailsManager.DEVELOPMENT_USER_ID,
        subjectAudience: Any? = listOf("backend-api"),
        tenantId: String = "tenant-a",
        subjectResource: String? = "https://api.example.com/tenants/$tenantId",
        scopes: Set<String> = IdpScopes.SUPPORTED - IdpScopes.IDENTITY - IdpScopes.TENANT_JOIN,
        jti: String? = "jti-${UUID.randomUUID()}",
        clientId: String = "client-123",
    ): String {
        val tokenValue = "subject-token-${UUID.randomUUID()}"
        val registeredClient = registeredClientRepository.findByClientId(clientId)
            ?: error("$clientId is required")
        val authentication = UsernamePasswordAuthenticationToken.authenticated(
            dev.usbharu.toloidp.user.IdpUserDetailsManager.DEVELOPMENT_USER_ID,
            null,
            listOf(SimpleGrantedAuthority("ROLE_USER")),
        )
        val now = Instant.now()
        val token = OAuth2AccessToken(
            OAuth2AccessToken.TokenType.BEARER,
            tokenValue,
            now.minusSeconds(60),
            now.plusSeconds(3600),
            scopes,
        )
        val authorization = OAuth2Authorization.withRegisteredClient(registeredClient)
            .principalName(dev.usbharu.toloidp.user.IdpUserDetailsManager.DEVELOPMENT_USER_ID)
            .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
            .authorizedScopes(scopes)
            .attribute(Principal::class.java.name, authentication)
            .token(token) { metadata ->
                val claims = linkedMapOf<String, Any>(
                    "iss" to "http://localhost:8080",
                    "client_id" to clientId,
                    "scope" to scopes.joinToString(" "),
                    "token_use" to tokenUse,
                    "tenant_id" to tenantId,
                    "iat" to now.minusSeconds(60),
                    "nbf" to now.minusSeconds(60),
                    "exp" to now.plusSeconds(3600),
                )
                if (subject != null) {
                    claims["sub"] = subject
                }
                if (subjectAudience != null) {
                    claims["aud"] = subjectAudience
                }
                if (subjectResource != null) {
                    claims["resource"] = subjectResource
                }
                if (jti != null) {
                    claims["jti"] = jti
                }
                metadata[OAuth2Authorization.Token.CLAIMS_METADATA_NAME] = claims
            }
            .build()
        authorizationService.save(authorization)
        return tokenValue
    }

    private fun latestAudit(): Map<String, Any?> =
        auditLogRepository.findAll()
            .maxBy { it.id ?: 0 }
            .let {
                mapOf(
                    "client_id" to it.clientId,
                    "subject" to it.subject,
                    "source_token_use" to it.sourceTokenUse,
                    "event_type" to it.eventType,
                    "requested_token_use" to it.requestedTokenUse,
                    "requested_audience" to it.requestedAudience,
                    "requested_resource" to it.requestedResource,
                    "requested_scope" to it.requestedScope,
                    "issued_scope" to it.issuedScope,
                    "tenant_id" to it.tenantId,
                    "event_id" to it.eventId,
                    "result" to it.result,
                    "failure_reason" to it.failureReason,
                    "issued_jti" to it.issuedJti,
                )
            }

    private fun replaceClient123Policy(
        clientType: ClientType = ClientType.CONFIDENTIAL,
        allowedGrantTypes: Set<String> = setOf(AuthorizationGrantType.TOKEN_EXCHANGE.value),
        allowedTransitions: Set<String> = setOf(TOKEN_EXCHANGE_TRANSITION_TENANT_TO_EVENT),
        allowedAudiences: Set<String> = setOf("backend-api"),
        allowedScopes: Set<String> = IdpScopes.SUPPORTED,
    ) {
        registeredClientRepository.clearPolicy("client-123")
        registeredClientRepository.savePolicy(
            ClientPolicy(
                clientId = "client-123",
                clientType = clientType,
                allowedGrantTypes = allowedGrantTypes,
                allowedTransitions = allowedTransitions,
                allowedAudiences = allowedAudiences,
                allowedScopes = allowedScopes,
                tenantAccessTtl = java.time.Duration.ofSeconds(900),
                eventAccessTtl = java.time.Duration.ofSeconds(600),
            ),
        )
    }

    private fun ensurePublicPolicyClient() {
        val existing = registeredClientRepository.findByClientId(PUBLIC_POLICY_CLIENT_ID)
        val client = RegisteredClient.withId(existing?.id ?: UUID.randomUUID().toString())
            .clientId(PUBLIC_POLICY_CLIENT_ID)
            .clientName("Public token exchange test client")
            .clientAuthenticationMethods { methods ->
                methods.clear()
                methods.add(ClientAuthenticationMethod.NONE)
            }
            .authorizationGrantTypes { grants ->
                grants.clear()
                grants.add(AuthorizationGrantType.AUTHORIZATION_CODE)
                grants.add(AuthorizationGrantType.TOKEN_EXCHANGE)
            }
            .redirectUris { uris ->
                uris.clear()
                uris.add("https://example.invalid/callback")
            }
            .clientSettings(ClientSettings.builder().requireProofKey(true).requireAuthorizationConsent(false).build())
            .build()
        registeredClientRepository.save(client)
        registeredClientRepository.clearPolicy(PUBLIC_POLICY_CLIENT_ID)
        registeredClientRepository.savePolicy(
            ClientPolicy(
                clientId = PUBLIC_POLICY_CLIENT_ID,
                clientType = ClientType.PUBLIC,
                allowedGrantTypes = setOf(
                    AuthorizationGrantType.AUTHORIZATION_CODE.value,
                    AuthorizationGrantType.TOKEN_EXCHANGE.value,
                ),
                allowedTransitions = setOf(TOKEN_EXCHANGE_TRANSITION_TENANT_TO_EVENT),
                allowedAudiences = setOf("backend-api"),
                allowedScopes = IdpScopes.SUPPORTED,
                tenantAccessTtl = java.time.Duration.ofSeconds(900),
                eventAccessTtl = java.time.Duration.ofSeconds(600),
            ),
        )
    }

    private fun ensureOtherConfidentialClient() {
        if (registeredClientRepository.findByClientId(OTHER_CONFIDENTIAL_CLIENT_ID) == null) {
            registeredClientRepository.save(
                RegisteredClient.withId(UUID.randomUUID().toString())
                    .clientId(OTHER_CONFIDENTIAL_CLIENT_ID)
                    .clientSecret(passwordEncoder.encode(OTHER_CONFIDENTIAL_CLIENT_SECRET)!!)
                    .clientName("Other confidential token exchange test client")
                    .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                    .authorizationGrantType(AuthorizationGrantType.TOKEN_EXCHANGE)
                    .clientSettings(ClientSettings.builder().requireAuthorizationConsent(false).build())
                    .build(),
            )
        }
        registeredClientRepository.clearPolicy(OTHER_CONFIDENTIAL_CLIENT_ID)
        registeredClientRepository.savePolicy(
            ClientPolicy(
                clientId = OTHER_CONFIDENTIAL_CLIENT_ID,
                clientType = ClientType.CONFIDENTIAL,
                allowedGrantTypes = setOf(AuthorizationGrantType.TOKEN_EXCHANGE.value),
                allowedTransitions = setOf(TOKEN_EXCHANGE_TRANSITION_TENANT_TO_EVENT),
                allowedAudiences = setOf("backend-api"),
                allowedScopes = IdpScopes.SUPPORTED,
                tenantAccessTtl = java.time.Duration.ofSeconds(900),
                eventAccessTtl = java.time.Duration.ofSeconds(600),
            ),
        )
    }

    private fun ensureEdgePageClient() {
        if (registeredClientRepository.findByClientId(EDGE_PAGE_CLIENT_ID) == null) {
            registeredClientRepository.save(
                RegisteredClient.withId(UUID.randomUUID().toString())
                    .clientId(EDGE_PAGE_CLIENT_ID)
                    .clientSecret(passwordEncoder.encode(EDGE_PAGE_CLIENT_SECRET)!!)
                    .clientName("Observation page token exchange test client")
                    .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                    .authorizationGrantType(AuthorizationGrantType.TOKEN_EXCHANGE)
                    .clientSettings(ClientSettings.builder().requireAuthorizationConsent(false).build())
                    .build(),
            )
        }
        registeredClientRepository.clearPolicy(EDGE_PAGE_CLIENT_ID)
        registeredClientRepository.savePolicy(
            ClientPolicy(
                clientId = EDGE_PAGE_CLIENT_ID,
                clientType = ClientType.CONFIDENTIAL,
                allowedGrantTypes = setOf(AuthorizationGrantType.TOKEN_EXCHANGE.value),
                allowedTransitions = setOf(TOKEN_EXCHANGE_TRANSITION_TENANT_TO_EVENT),
                allowedAudiences = setOf("backend-api"),
                allowedScopes = IdpScopes.SUPPORTED,
                tenantAccessTtl = java.time.Duration.ofSeconds(900),
                eventAccessTtl = java.time.Duration.ofSeconds(600),
            ),
        )
    }

    private companion object {
        const val PUBLIC_POLICY_CLIENT_ID = "public-token-exchange-client"
        const val OTHER_CONFIDENTIAL_CLIENT_ID = "other-token-exchange-client"
        const val OTHER_CONFIDENTIAL_CLIENT_SECRET = "other-secret"
        const val EDGE_PAGE_CLIENT_ID = "edge-page"
        const val EDGE_PAGE_CLIENT_SECRET = "edge-page-secret"
        const val CONNECTION_CLIENT_ID = "observation-connection"
        const val CONNECTION_CLIENT_SECRET = "secret"

        private val relationPaths = CopyOnWriteArrayList<String>()

        @Volatile
        private var relationEventRoles = "[]"

        private val relationServer = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
            createContext("/") { exchange ->
                relationPaths.add(exchange.requestURI.rawPath)
                val body = """{"memberships": [{"user_id": "${IdpUserDetailsManager.DEVELOPMENT_USER_ID}", "tenant_id": "tenant-a", "tenant_role": "owner", "event_roles": $relationEventRoles}]}"""
                    .toByteArray()
                exchange.responseHeaders.add("Content-Type", "application/json")
                exchange.sendResponseHeaders(200, body.size.toLong())
                exchange.responseBody.use { it.write(body) }
            }
            // Start on a daemon thread so test and AOT JVMs can exit. Do not use a
            // lambda hosted by this class: Kotlin 2.4 hidden classes require the host
            // class to be initialized, and joining such a thread from the class
            // initializer deadlocks.
            val ready = CountDownLatch(1)
            Thread(RelationServerStarter(this, ready)).apply {
                isDaemon = true
                start()
            }
            check(ready.await(30, TimeUnit.SECONDS)) { "Relation stub did not start" }
        }

        private class RelationServerStarter(
            private val server: HttpServer,
            private val ready: CountDownLatch,
        ) : Runnable {
            override fun run() {
                server.start()
                ready.countDown()
            }
        }

        @AfterAll
        @JvmStatic
        fun stopRelationServer() {
            relationServer.stop(0)
        }

        @DynamicPropertySource
        @JvmStatic
        fun relationProperties(registry: DynamicPropertyRegistry) {
            registry.add("tolo-idp.relation.base-url") { "http://127.0.0.1:${relationServer.address.port}" }
        }
    }
}
