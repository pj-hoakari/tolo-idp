pluginManagement {
    repositories {
        gradlePluginPortal()
        // The plugin portal proxies Maven Central and can lag behind a fresh
        // release. Fall back to Central directly so plugin resolution does not
        // depend on the portal's sync state.
        mavenCentral()
    }
}

rootProject.name = "tolo-idp"
