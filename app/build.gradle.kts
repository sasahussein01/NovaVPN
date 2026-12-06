plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.sasahussein.novavpn"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.sasahussein.novavpn"
        minSdk = 24
        targetSdk = 33
        versionCode = 7
        versionName = "1.2.1"
        resourceConfigurations += listOf("en", "ar")
        ndk { abiFilters += listOf("arm64-v8a", "armeabi-v7a") }
    }

    signingConfigs {
        create("release") {
            val ks = System.getenv("NOVA_KEYSTORE") ?: "/home/sandbox/keys/novavpn.jks"
            if (file(ks).exists()) {
                storeFile = file(ks)
                storePassword = System.getenv("NOVA_KS_PASS") ?: "novavpn2026"
                keyAlias = System.getenv("NOVA_KEY_ALIAS") ?: "novavpn"
                keyPassword = System.getenv("NOVA_KEY_PASS") ?: "novavpn2026"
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
    kotlinOptions { jvmTarget = "17" }
    buildFeatures { viewBinding = false; buildConfig = true }
    packaging {
        resources.excludes += setOf("META-INF/*.kotlin_module")
        jniLibs { useLegacyPackaging = true }
    }
    testOptions { unitTests.isIncludeAndroidResources = true }
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.google.android.material:material:1.12.0")
    implementation("androidx.constraintlayout:constraintlayout:2.1.4")
    implementation("androidx.recyclerview:recyclerview:1.3.2")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.4")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1")
    implementation("com.wireguard.android:tunnel:1.0.20230706")
    implementation(files("libs/hev-socks5-tunnel.aar"))
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.robolectric:robolectric:4.12.2")
}
