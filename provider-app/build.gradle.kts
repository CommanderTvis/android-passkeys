plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.ksp)
}

android {
    namespace = "dev.localpasskeys.provider"
    compileSdk {
        // Compose 1.13 needs the 37.1+ platform; minSdk and targetSdk stay at Android 17 (API 37).
        version = release(37) { minorApiLevel = 2 }
    }
    defaultConfig {
        applicationId = "dev.localpasskeys.provider"
        minSdk = 37
        targetSdk = 37
        // The nightly passes the commit count and a dated name, so each night installs over the last.
        versionCode = providers.gradleProperty("localPasskeys.versionCode").orNull?.toInt() ?: 1
        versionName = providers.gradleProperty("localPasskeys.versionName").orNull ?: "0.1"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }
    buildFeatures { compose = true }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    packaging {
        resources.excludes += setOf("META-INF/versions/9/OSGI-INF/MANIFEST.MF", "META-INF/DEPENDENCIES")
    }
    lint {
        warningsAsErrors = false
        abortOnError = true
    }
}

kotlin {
    compilerOptions { allWarningsAsErrors.set(true) }
}

dependencies {
    implementation(project(":webauthn-core"))
    implementation(platform(libs.compose.bom))
    implementation(libs.compose.material3)
    implementation(libs.compose.ui)
    implementation(libs.activity.compose)
    implementation(libs.credentials)
    implementation(libs.biometric)
    implementation(libs.room.runtime)
    implementation(libs.room.ktx)
    implementation(libs.coroutines.android)
    ksp(libs.room.compiler)
    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.androidx.test.ext.junit)
}
