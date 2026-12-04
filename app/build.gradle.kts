plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

// Release signing comes ONLY from the owner's GitHub secrets (decoded by the workflow).
// No fallback key: a release build without them fails.
fun req(name: String): String =
    System.getenv(name) ?: throw GradleException("missing signing setting $name (set it as a GitHub secret)")

android {
    namespace = "za.hcos.approver"
    compileSdk = 35

    defaultConfig {
        applicationId = "za.hcos.approver"
        minSdk = 30
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"
    }

    signingConfigs {
        create("release") {
            if (gradle.startParameter.taskNames.any { it.contains("Release", ignoreCase = true) }) {
                storeFile = file(req("HCOS_KEYSTORE_FILE"))
                storeType = "pkcs12"
                storePassword = req("HCOS_KEYSTORE_PASSWORD")
                keyAlias = req("HCOS_KEY_ALIAS")
                keyPassword = req("HCOS_KEYSTORE_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            signingConfig = signingConfigs.getByName("release")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
}

dependencies {
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("androidx.biometric:biometric:1.1.0")
}
