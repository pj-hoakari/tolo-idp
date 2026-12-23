package dev.usbharu.toloidp.config

import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import org.springframework.boot.context.config.ConfigDataEnvironmentPostProcessor
import org.springframework.core.env.ConfigurableEnvironment
import org.springframework.core.env.StandardEnvironment
import org.springframework.core.io.DefaultResourceLoader
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

@Tag("unit")
class DevelopmentProfileTests {
    @Test
    fun nativeProfileLoadsSharedDevelopmentSettingsAndContainerEndpoints() {
        val environment = loadProfile("dev-native")

        assertSharedDevelopmentSettings(environment, "dev-native")
        assertEquals("jdbc:postgresql://db:5432/tolo_idp", environment.getProperty("spring.datasource.url"))
        assertEquals("http://relation-stub:8080", environment.getProperty("tolo-idp.relation.base-url"))
        assertEquals("redis://redis:6379", environment.getProperty("tolo-idp.rate-limit.redis.uri"))
    }

    @Test
    fun productionProfileDisablesDevelopmentSettings() {
        val environment = loadProfile("production")

        assertEquals(listOf("production"), environment.activeProfiles.toList())
        assertEquals("false", environment.getProperty("tolo-idp.seed.enabled"))
        assertNull(environment.getProperty("tolo-idp.seed.users-file"))
        assertEquals("false", environment.getProperty("tolo-idp.jwk.allow-ephemeral"))
        assertEquals("org.postgresql.Driver", environment.getProperty("spring.datasource.driver-class-name"))
        assertEquals("classpath:db/postgresql", environment.getProperty("spring.flyway.locations"))
        assertNull(
            environment.getProperty(
                "spring.security.oauth2.authorizationserver.client.client-123.registration.client-id",
            ),
        )
        assertNull(environment.getProperty("tolo-idp.login.page-url"))
        assertNull(environment.getProperty("tolo-idp.login.error-page-url"))
        assertEquals("__Host-tolo_idp_session", environment.getProperty("server.servlet.session.cookie.name"))
        assertEquals("true", environment.getProperty("server.servlet.session.cookie.secure"))
        assertEquals("true", environment.getProperty("server.servlet.session.cookie.http-only"))
        assertEquals("lax", environment.getProperty("server.servlet.session.cookie.same-site"))
        assertEquals("/", environment.getProperty("server.servlet.session.cookie.path"))
        assertEquals("native", environment.getProperty("server.forward-headers-strategy"))
    }

    @Test
    fun jvmProfileLoadsSharedDevelopmentSettingsAndContainerEndpoints() {
        val environment = loadProfile("dev-jvm")

        assertSharedDevelopmentSettings(environment, "dev-jvm")
        assertEquals("jdbc:postgresql://db:5432/tolo_idp", environment.getProperty("spring.datasource.url"))
        assertEquals("http://relation-stub:8080", environment.getProperty("tolo-idp.relation.base-url"))
        assertEquals("redis://redis:6379", environment.getProperty("tolo-idp.rate-limit.redis.uri"))
    }

    @Test
    fun developmentProfileRegistersTheObservationPageMachineClient() {
        val environment = loadProfile("dev-jvm")

        val prefix = "spring.security.oauth2.authorizationserver.client.edge-page.registration"
        assertEquals("edge-page", environment.getProperty("$prefix.client-id"))
        assertEquals(
            "authorization_code",
            environment.getProperty("$prefix.authorization-grant-types[0]"),
        )
        assertEquals(
            "urn:ietf:params:oauth:grant-type:token-exchange",
            environment.getProperty("$prefix.authorization-grant-types[2]"),
        )
        assertEquals("openid", environment.getProperty("$prefix.scopes[0]"))
        assertEquals("events.report", environment.getProperty("$prefix.scopes[2]"))
        assertEquals(
            "http://localhost:3000/api/auth/machine/callback",
            environment.getProperty("$prefix.redirect-uris[0]"),
        )
        assertEquals(
            "backend-api",
            environment.getProperty("tolo-idp.clients.edge-page.allowed-audiences[0]"),
        )
        assertEquals(
            "tenant_access:event_access",
            environment.getProperty("tolo-idp.clients.edge-page.allowed-token-exchange-transitions[0]"),
        )
        assertEquals("10m", environment.getProperty("tolo-idp.clients.edge-page.event-access-ttl"))
    }

    @Test
    fun nativeDevelopmentSettingsOverrideProductionProfileRecordedByAot() {
        val environment = loadProfile("production", "dev-native")

        assertEquals("true", environment.getProperty("tolo-idp.seed.enabled"))
        assertEquals("true", environment.getProperty("tolo-idp.jwk.allow-ephemeral"))
        assertEquals("http://localhost:18080", environment.getProperty("tolo-idp.issuer"))
        assertEquals(
            "client-123",
            environment.getProperty(
                "spring.security.oauth2.authorizationserver.client.client-123.registration.client-id",
            ),
        )
        assertEquals("tolo_idp_session", environment.getProperty("server.servlet.session.cookie.name"))
        assertEquals("false", environment.getProperty("server.servlet.session.cookie.secure"))
    }

    private fun loadProfile(vararg profiles: String): ConfigurableEnvironment {
        val environment = StandardEnvironment()
        // Ignore host SPRING_PROFILES_ACTIVE so only [profiles] are activated.
        environment.propertySources.remove("systemEnvironment")
        // Use the main YAML file only, excluding application.properties in test resources.
        // spring.config.location must be visible during ConfigData bootstrap; clear it afterward so
        // it does not leak to other tests in the same JVM.
        val configLocationKey = "spring.config.location"
        val previousConfigLocation = System.getProperty(configLocationKey)
        System.setProperty(configLocationKey, "classpath:/application.yaml")
        try {
            ConfigDataEnvironmentPostProcessor.applyTo(
                environment,
                DefaultResourceLoader(javaClass.classLoader),
                null,
                profiles.toList(),
            )
        } finally {
            if (previousConfigLocation == null) {
                System.clearProperty(configLocationKey)
            } else {
                System.setProperty(configLocationKey, previousConfigLocation)
            }
        }
        return environment
    }

    private fun assertSharedDevelopmentSettings(environment: ConfigurableEnvironment, profile: String) {
        assertTrue(profile in environment.activeProfiles)
        assertEquals(listOf(profile), environment.activeProfiles.toList())
        assertEquals("http://localhost:18080", environment.getProperty("tolo-idp.issuer"))
        assertEquals("true", environment.getProperty("tolo-idp.seed.enabled"))
        assertEquals(
            "client-123",
            environment.getProperty(
                "spring.security.oauth2.authorizationserver.client.client-123.registration.client-id",
            ),
        )
        assertEquals(
            "15m",
            environment.getProperty(
                "spring.security.oauth2.authorizationserver.client.client-123.token.access-token-time-to-live",
            ),
        )
        assertEquals("true", environment.getProperty("tolo-idp.jwk.allow-ephemeral"))
        assertEquals("org.postgresql.Driver", environment.getProperty("spring.datasource.driver-class-name"))
        assertEquals("classpath:db/postgresql", environment.getProperty("spring.flyway.locations"))
        assertEquals("http://localhost:3000/login", environment.getProperty("tolo-idp.login.page-url"))
        assertEquals("http://localhost:3000/auth/error", environment.getProperty("tolo-idp.login.error-page-url"))
        assertEquals("classpath:seed/users.json", environment.getProperty("tolo-idp.seed.users-file"))
        assertEquals("tolo_idp_session", environment.getProperty("server.servlet.session.cookie.name"))
        assertEquals("false", environment.getProperty("server.servlet.session.cookie.secure"))
        assertEquals("true", environment.getProperty("server.servlet.session.cookie.http-only"))
        assertEquals("lax", environment.getProperty("server.servlet.session.cookie.same-site"))
    }
}
