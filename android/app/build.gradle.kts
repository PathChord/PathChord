plugins {
    id("com.android.application") version "9.1.0"
    id("org.jetbrains.kotlin.plugin.compose") version "2.2.10"
}

android {
    buildFeatures { compose = true }
    androidResources {
        generateLocaleConfig = true
        localeFilters += setOf("en", "zh-rCN")
    }
    namespace = "org.pathchord.android"
    compileSdk {
        version = release(36) { minorApiLevel = 1 }
    }
    buildToolsVersion = "36.0.0"

    defaultConfig {
        applicationId = "org.pathchord.android"
        minSdk = 28
        targetSdk = 36
        versionCode = 2
        versionName = "0.3.0"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        ndk.abiFilters += listOf("arm64-v8a", "x86_64")
    }
    buildTypes {
        debug { applicationIdSuffix = ".debug" }
    }
}

abstract class CopyExample : DefaultTask() {
    @get:InputFile abstract val source: RegularFileProperty
    @get:OutputDirectory abstract val output: DirectoryProperty

    @TaskAction fun copy() {
        source.get().asFile.copyTo(output.file("ingress-tun.yaml").get().asFile, overwrite = true)
    }
}

androidComponents {
    beforeVariants(selector().withBuildType("release")) { it.enable = false }
    onVariants { variant ->
        val assets = tasks.register<CopyExample>("copyTunExample") {
            source.set(rootProject.file("../examples/ingress-tun.yaml"))
            output.set(layout.buildDirectory.dir("generated/tunExample"))
        }
        variant.sources.assets?.addGeneratedSourceDirectory(assets) { it.output }
    }
}

dependencies {
    implementation(platform("androidx.compose:compose-bom:2025.09.01"))
    implementation("androidx.activity:activity-compose:1.11.0")
    implementation("com.google.zxing:core:3.5.4")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.9.4")
    implementation("androidx.lifecycle:lifecycle-viewmodel-ktx:2.9.4")
    androidTestImplementation(platform("androidx.compose:compose-bom:2025.09.01"))
    androidTestImplementation("androidx.compose.ui:ui-test-junit4")
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.json:json:20250517")
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test:core:1.7.0")
}
