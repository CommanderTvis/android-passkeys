plugins {
    alias(libs.plugins.kotlin.jvm)
    alias(libs.plugins.kotlin.serialization)
}

kotlin {
    jvmToolchain(21)
    compilerOptions {
        // Android apps consume this library, so its bytecode stays at a level d8 accepts everywhere.
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
        allWarningsAsErrors.set(true)
    }
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

dependencies {
    api(libs.bcprov)
    api(libs.serialization.json)
    testImplementation(libs.junit.jupiter)
    testImplementation(libs.bcpkix)
    testRuntimeOnly(libs.junit.launcher)
}

tasks.test {
    useJUnitPlatform()
    // The vectors test writes every case it checks here; `mise run vectors` copies them to web-verifier.
    val vectors = layout.buildDirectory.file("test-vectors/vectors.json")
    outputs.file(vectors)
    systemProperty("vectors.out", vectors.get().asFile.path)
}
