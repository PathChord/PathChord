plugins {
    id("com.android.application") version "9.1.0"
}

android {
    namespace = "org.pathchord.android"
    compileSdk {
        version = release(36) { minorApiLevel = 1 }
    }
    buildToolsVersion = "36.0.0"

    defaultConfig {
        applicationId = "org.pathchord.android"
        minSdk = 28
        targetSdk = 36
        versionCode = 1
        versionName = "0.1"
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
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("androidx.test:core:1.7.0")
}
