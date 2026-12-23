package dev.usbharu.toloidp.config

import dev.usbharu.toloidp.relation.HttpRelationService
import org.assertj.core.api.Assertions.assertThat
import org.flywaydb.core.internal.exception.FlywaySqlException
import org.junit.jupiter.api.Tag
import org.junit.jupiter.api.Test
import org.springframework.aot.hint.MemberCategory
import org.springframework.aot.hint.RuntimeHints
import org.springframework.aot.hint.predicate.RuntimeHintsPredicates
import java.sql.SQLException
import javax.sql.DataSource

@Tag("unit")
class ToloIdpRuntimeHintsTest {

    private val hints = RuntimeHints().also { ToloIdpRuntimeHints().registerHints(it, null) }

    @Test
    fun `registers reflection hints for the relation API response and its nested types`() {
        val types = listOf(
            HttpRelationService.MembershipsResponse::class.java,
            HttpRelationService.MembershipNode::class.java,
            HttpRelationService.EventRoleNode::class.java,
        )

        types.forEach { type ->
            assertThat(
                RuntimeHintsPredicates.reflection()
                    .onType(type)
                    .withMemberCategory(MemberCategory.INVOKE_DECLARED_CONSTRUCTORS),
            ).describedAs("reflection hint for %s", type.name).accepts(hints)
        }
    }

    @Test
    fun `registers reflection and resource hints for the seed users file`() {
        listOf(SeedUsersFile::class.java, SeedUser::class.java).forEach { type ->
            assertThat(
                RuntimeHintsPredicates.reflection()
                    .onType(type)
                    .withMemberCategory(MemberCategory.INVOKE_DECLARED_CONSTRUCTORS),
            ).describedAs("reflection hint for %s", type.name).accepts(hints)
        }
        assertThat(RuntimeHintsPredicates.resource().forResource("seed/users.json")).accepts(hints)
    }

    @Test
    fun `registers reflection hints for the SQL exceptions that Flyway inspects reflectively`() {
        val lookup = FlywaySqlException::class.java.getDeclaredMethod("getSpecificFlywaySqlExceptionClasses")
        lookup.isAccessible = true
        val types = (lookup.invoke(null) as List<*>).map { it as Class<*> }

        assertThat(types).isNotEmpty()
        types.forEach { type ->
            assertThat(
                RuntimeHintsPredicates.reflection()
                    .onMethodInvocation(type.getMethod("isFlywaySpecificVersionOf", SQLException::class.java)),
            ).describedAs("method hint for %s", type.name).accepts(hints)
            assertThat(
                RuntimeHintsPredicates.reflection()
                    .onConstructorInvocation(
                        type.getDeclaredConstructor(SQLException::class.java, DataSource::class.java),
                    ),
            ).describedAs("constructor hint for %s", type.name).accepts(hints)
        }
    }
}
