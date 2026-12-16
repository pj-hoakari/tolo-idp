package dev.usbharu.toloidp.security

import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import dev.usbharu.toloidp.relation.EventMembership
import dev.usbharu.toloidp.relation.RelationMembershipCache
import dev.usbharu.toloidp.relation.RelationMembershipCacheId
import dev.usbharu.toloidp.relation.RelationMembershipCacheRepository
import dev.usbharu.toloidp.relation.TenantMembership
import dev.usbharu.toloidp.scope.RelationRole
import dev.usbharu.toloidp.user.IdpUserDetailsManager
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.boot.test.web.server.LocalServerPort
import org.springframework.security.oauth2.jwt.JwtDecoder
import tools.jackson.core.type.TypeReference
import tools.jackson.databind.ObjectMapper
import java.net.CookieManager
import java.net.CookiePolicy
import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.security.KeyPairGenerator
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.time.Duration
import java.time.Instant
import java.util.Date
import java.util.UUID
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

@SpringBootTest(
    webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
    properties = [
        "server.address=127.0.0.1",
        "server.servlet.session.cookie.secure=false",
        "spring.datasource.url=jdbc:h2:mem:dpop-public-client-flow;DB_CLOSE_DELAY=-1;DATABASE_TO_UPPER=false",
        "spring.security.oauth2.authorizationserver.client.dpop-staff-app.registration.client-id=dpop-staff-client",
        "spring.security.oauth2.authorizationserver.client.dpop-staff-app.registration.client-authentication-methods=none",
        "spring.security.oauth2.authorizationserver.client.dpop-staff-app.registration.authorization-grant-types=authorization_code,refresh_token,urn:ietf:params:oauth:grant-type:token-exchange",
        "spring.security.oauth2.authorizationserver.client.dpop-staff-app.registration.redirect-uris=https://example.invalid/callback",
        "spring.security.oauth2.authorizationserver.client.dpop-staff-app.registration.scopes=openid,tenant.read,events.read,events.operate",
        "spring.security.oauth2.authorizationserver.client.dpop-staff-app.require-proof-key=true",
        "spring.security.oauth2.authorizationserver.client.dpop-staff-app.token.reuse-refresh-tokens=false",
        "spring.security.oauth2.authorizationserver.client.dpop-staff-app.token.refresh-token-time-to-live=1h",
        "tolo-idp.clients.dpop-staff-app.allowed-audiences=configured-api",
        "tolo-idp.clients.dpop-staff-app.allowed-token-exchange-transitions=tenant_access:event_access",
    ],
)
class DpopPublicClientTokenFlowTests(
    @LocalServerPort private val port: Int,
    @Autowired private val memberships: RelationMembershipCacheRepository,
    @Autowired private val decoder: JwtDecoder,
    @Autowired private val mapper: ObjectMapper,
) {
    private val tokenUrl get() = "http://127.0.0.1:$port/oauth2/token"

    @BeforeEach
    fun seedMembership() {
        memberships.deleteAll()
        memberships.save(
            RelationMembershipCache(
                cacheId = RelationMembershipCacheId("tenant-a", IdpUserDetailsManager.DEVELOPMENT_USER_ID),
                membership = TenantMembership(
                    "tenant-a",
                    RelationRole.OWNER,
                    listOf(EventMembership("event-1", RelationRole.OWNER)),
                ),
                cachedAt = Instant.now(),
                expiresAt = Instant.now().plusSeconds(300),
            ),
        )
    }

    @Test
    fun keepsLegacyBearerOnlyFlowWithoutRefreshTokenWhenNoDpopProofIsSent() {
        HttpClient.newBuilder().cookieHandler(CookieManager(null, CookiePolicy.ACCEPT_ALL)).build().use { http ->
            val code = authorizeCode(http)
            val response = tokenRequest(
                http,
                mapOf(
                    "grant_type" to "authorization_code",
                    "client_id" to CLIENT_ID,
                    "code" to code,
                    "redirect_uri" to REDIRECT_URI,
                    "code_verifier" to CODE_VERIFIER,
                ),
            )

            assertEquals(200, response.statusCode())
            val body = json(response)
            assertNull(body["refresh_token"])
            assertEquals("Bearer", body["token_type"])
            val accessToken = decoder.decode(body["access_token"] as String)
            assertNull(accessToken.claims["cnf"])
            assertEquals("tenant_access", accessToken.claims["token_use"])
        }
    }

    @Test
    fun issuesDpopBoundAccessTokenAndRefreshTokenForPublicClientWithProof() {
        HttpClient.newBuilder().cookieHandler(CookieManager(null, CookiePolicy.ACCEPT_ALL)).build().use { http ->
            val key = DpopKey()
            val code = authorizeCode(http)
            val response = tokenRequest(
                http,
                mapOf(
                    "grant_type" to "authorization_code",
                    "client_id" to CLIENT_ID,
                    "code" to code,
                    "redirect_uri" to REDIRECT_URI,
                    "code_verifier" to CODE_VERIFIER,
                ),
                dpopProof = key.proof(tokenUrl),
            )

            assertEquals(200, response.statusCode())
            val body = json(response)
            assertEquals("DPoP", body["token_type"])
            val refreshToken = body["refresh_token"] as? String
            assertTrue(!refreshToken.isNullOrBlank())
            val accessToken = decoder.decode(body["access_token"] as String)
            assertEquals(key.thumbprint, accessToken.claims.cnfJkt())
            assertEquals("tenant_access", accessToken.claims["token_use"])
            assertNotNull(body["id_token"])
        }
    }

    @Test
    fun rejectsMalformedDpopProofOnAuthorizationCodeExchange() {
        HttpClient.newBuilder().cookieHandler(CookieManager(null, CookiePolicy.ACCEPT_ALL)).build().use { http ->
            val code = authorizeCode(http)
            val response = tokenRequest(
                http,
                mapOf(
                    "grant_type" to "authorization_code",
                    "client_id" to CLIENT_ID,
                    "code" to code,
                    "redirect_uri" to REDIRECT_URI,
                    "code_verifier" to CODE_VERIFIER,
                ),
                dpopProof = "not-a-dpop-proof",
            )

            assertEquals(400, response.statusCode())
            assertEquals("invalid_dpop_proof", json(response)["error"])
        }
    }

    @Test
    fun refreshRequiresSameDpopKeyAndRotatesRefreshToken() {
        HttpClient.newBuilder().cookieHandler(CookieManager(null, CookiePolicy.ACCEPT_ALL)).build().use { http ->
            val key = DpopKey()
            val initial = issueWithDpop(http, key)
            val firstRefreshToken = initial.getValue("refresh_token") as String

            val missingProof = refreshRequest(http, firstRefreshToken, dpopProof = null)
            assertEquals(400, missingProof.statusCode())
            assertEquals("invalid_dpop_proof", json(missingProof)["error"])

            val wrongKey = refreshRequest(http, firstRefreshToken, dpopProof = DpopKey().proof(tokenUrl))
            assertEquals(400, wrongKey.statusCode())
            assertEquals("invalid_dpop_proof", json(wrongKey)["error"])

            val refreshed = refreshRequest(http, firstRefreshToken, dpopProof = key.proof(tokenUrl))
            assertEquals(200, refreshed.statusCode())
            val refreshedBody = json(refreshed)
            assertEquals("DPoP", refreshedBody["token_type"])
            val secondRefreshToken = refreshedBody["refresh_token"] as String
            assertNotEquals(firstRefreshToken, secondRefreshToken)
            val refreshedAccess = decoder.decode(refreshedBody["access_token"] as String)
            assertEquals(key.thumbprint, refreshedAccess.claims.cnfJkt())

            val reused = refreshRequest(http, firstRefreshToken, dpopProof = key.proof(tokenUrl))
            assertEquals(400, reused.statusCode())
            assertEquals("invalid_grant", json(reused)["error"])

            val afterReuse = refreshRequest(http, secondRefreshToken, dpopProof = key.proof(tokenUrl))
            assertEquals(200, afterReuse.statusCode())
            val afterReuseBody = json(afterReuse)
            assertEquals("DPoP", afterReuseBody["token_type"])
            assertEquals(
                key.thumbprint,
                decoder.decode(afterReuseBody["access_token"] as String).claims.cnfJkt(),
            )
        }
    }

    @Test
    fun tokenExchangeRequiresProofForBoundSubjectTokenAndKeepsBinding() {
        HttpClient.newBuilder().cookieHandler(CookieManager(null, CookiePolicy.ACCEPT_ALL)).build().use { http ->
            val key = DpopKey()
            val tokens = issueWithDpop(http, key)
            val tenantToken = tokens.getValue("access_token") as String

            val missingProof = tokenExchange(http, tenantToken, dpopProof = null)
            assertEquals(400, missingProof.statusCode())
            assertEquals("invalid_dpop_proof", json(missingProof)["error"])

            val wrongKey = tokenExchange(http, tenantToken, dpopProof = DpopKey().proof(tokenUrl))
            assertEquals(400, wrongKey.statusCode())
            assertEquals("invalid_dpop_proof", json(wrongKey)["error"])

            val exchanged = tokenExchange(http, tenantToken, dpopProof = key.proof(tokenUrl))
            assertEquals(200, exchanged.statusCode())
            val body = json(exchanged)
            assertEquals("DPoP", body["token_type"])
            val eventToken = decoder.decode(body["access_token"] as String)
            assertEquals("event_access", eventToken.claims["token_use"])
            assertEquals(key.thumbprint, eventToken.claims.cnfJkt())
            assertEquals(tenantTokenSubject(tenantToken), eventToken.subject)
        }
    }

    @Test
    fun tokenExchangeWithoutBindingStillWorksForLegacyUnboundToken() {
        HttpClient.newBuilder().cookieHandler(CookieManager(null, CookiePolicy.ACCEPT_ALL)).build().use { http ->
            val code = authorizeCode(http)
            val tokenResponse = tokenRequest(
                http,
                mapOf(
                    "grant_type" to "authorization_code",
                    "client_id" to CLIENT_ID,
                    "code" to code,
                    "redirect_uri" to REDIRECT_URI,
                    "code_verifier" to CODE_VERIFIER,
                ),
            )
            assertEquals(200, tokenResponse.statusCode())
            val tenantToken = json(tokenResponse).getValue("access_token") as String

            val exchanged = tokenExchange(http, tenantToken, dpopProof = null)
            assertEquals(200, exchanged.statusCode())
            val body = json(exchanged)
            assertEquals("Bearer", body["token_type"])
            val eventToken = decoder.decode(body["access_token"] as String)
            assertNull(eventToken.claims["cnf"])
        }
    }

    private fun issueWithDpop(http: HttpClient, key: DpopKey): Map<String, Any> {
        val code = authorizeCode(http)
        val response = tokenRequest(
            http,
            mapOf(
                "grant_type" to "authorization_code",
                "client_id" to CLIENT_ID,
                "code" to code,
                "redirect_uri" to REDIRECT_URI,
                "code_verifier" to CODE_VERIFIER,
            ),
            dpopProof = key.proof(tokenUrl),
        )
        assertEquals(200, response.statusCode())
        return json(response)
    }

    private fun authorizeCode(http: HttpClient): String {
        val query = form(
            mapOf(
                "response_type" to "code",
                "client_id" to CLIENT_ID,
                "redirect_uri" to REDIRECT_URI,
                "scope" to "openid tenant.read events.read events.operate",
                "audience" to "configured-api",
                "nonce" to "dpop-test-nonce",
                "resource" to "https://api.example.com/tenants/tenant-a",
                "code_challenge" to CODE_CHALLENGE,
                "code_challenge_method" to "S256",
            ),
        )
        val challenged = send(http, "/oauth2/authorize?$query")
        assertEquals(302, challenged.statusCode())
        val location = challenged.headers().firstValue("Location").orElseThrow()
        val challenge = loginChallenge(location)
        val login = send(
            http,
            "/api/login",
            body = """{"username":"user-123","password":"password","challenge":"$challenge"}""",
            contentType = "application/json",
        )
        assertEquals(200, login.statusCode())
        val resumed = send(http, "/oauth2/authorize?challenge=$challenge")
        assertEquals(302, resumed.statusCode())
        val codeLocation = URI.create(resumed.headers().firstValue("Location").orElseThrow())
        return parseQuery(codeLocation.rawQuery).getValue("code")
    }

    private fun refreshRequest(
        http: HttpClient,
        refreshToken: String,
        dpopProof: String?,
    ): HttpResponse<String> = tokenRequest(
        http,
        mapOf(
            "grant_type" to "refresh_token",
            "client_id" to CLIENT_ID,
            "refresh_token" to refreshToken,
        ),
        dpopProof = dpopProof,
    )

    private fun tokenExchange(
        http: HttpClient,
        subjectToken: String,
        dpopProof: String?,
    ): HttpResponse<String> = tokenRequest(
        http,
        mapOf(
            "grant_type" to "urn:ietf:params:oauth:grant-type:token-exchange",
            "client_id" to CLIENT_ID,
            "subject_token" to subjectToken,
            "subject_token_type" to "urn:ietf:params:oauth:token-type:access_token",
            "audience" to "configured-api",
            "resource" to "https://api.example.com/tenants/tenant-a/events/event-1",
            "scope" to "events.read",
        ),
        dpopProof = dpopProof,
    )

    private fun tokenRequest(
        http: HttpClient,
        values: Map<String, String>,
        dpopProof: String? = null,
    ): HttpResponse<String> {
        val builder = HttpRequest.newBuilder(URI.create(tokenUrl))
            .timeout(Duration.ofSeconds(10))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .POST(HttpRequest.BodyPublishers.ofString(form(values)))
        if (dpopProof != null) builder.header("DPoP", dpopProof)
        return http.send(builder.build(), HttpResponse.BodyHandlers.ofString())
    }

    private fun send(
        http: HttpClient,
        path: String,
        body: String? = null,
        contentType: String = "application/x-www-form-urlencoded",
    ): HttpResponse<String> {
        val builder = HttpRequest.newBuilder(URI.create("http://127.0.0.1:$port$path"))
            .timeout(Duration.ofSeconds(10))
        if (body != null) {
            builder.header("Content-Type", contentType).POST(HttpRequest.BodyPublishers.ofString(body))
        }
        return http.send(builder.build(), HttpResponse.BodyHandlers.ofString())
    }

    private fun json(response: HttpResponse<String>): Map<String, Any> =
        mapper.readValue(response.body(), object : TypeReference<Map<String, Any>>() {})

    private fun form(values: Map<String, String>): String = values.entries.joinToString("&") {
        URLEncoder.encode(it.key, Charsets.UTF_8) + "=" + URLEncoder.encode(it.value, Charsets.UTF_8)
    }

    private fun parseQuery(query: String): Map<String, String> =
        query.split('&').associate { entry ->
            val pair = entry.split('=', limit = 2)
            URLDecoder.decode(pair[0], Charsets.UTF_8) to URLDecoder.decode(pair[1], Charsets.UTF_8)
        }

    private fun tenantTokenSubject(token: String): String = decoder.decode(token).subject!!

    private fun Map<String, Any>.cnfJkt(): String? =
        (this["cnf"] as? Map<*, *>)?.get("jkt") as? String

    private class DpopKey {
        private val jwk: ECKey

        init {
            val generator = KeyPairGenerator.getInstance("EC")
            generator.initialize(ECGenParameterSpec("secp256r1"))
            val pair = generator.generateKeyPair()
            jwk = ECKey.Builder(Curve.P_256, pair.public as ECPublicKey)
                .privateKey(pair.private as ECPrivateKey)
                .build()
        }

        val thumbprint: String = jwk.computeThumbprint().toString()

        fun proof(
            targetUri: String,
            method: String = "POST",
        ): String {
            val header = JWSHeader.Builder(JWSAlgorithm.ES256)
                .type(JOSEObjectType("dpop+jwt"))
                .jwk(jwk.toPublicJWK())
                .build()
            val claims = JWTClaimsSet.Builder()
                .jwtID(UUID.randomUUID().toString())
                .claim("htm", method)
                .claim("htu", targetUri)
                .issueTime(Date())
                .build()
            val jwt = SignedJWT(header, claims)
            jwt.sign(ECDSASigner(jwk))
            return jwt.serialize()
        }
    }

    private companion object {
        const val CLIENT_ID = "dpop-staff-client"
        const val REDIRECT_URI = "https://example.invalid/callback"
        const val CODE_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        const val CODE_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    }
}
