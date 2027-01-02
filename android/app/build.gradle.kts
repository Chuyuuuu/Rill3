import java.util.Properties

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

val keystoreProps = Properties().apply {
    val f = rootProject.file("keystore.properties")
    if (f.isFile) {
        f.inputStream().use { load(it) }
    }
}

fun signingProp(propKey: String, envKey: String): String? =
    keystoreProps.getProperty(propKey)?.takeIf { it.isNotBlank() }
        ?: System.getenv(envKey)?.takeIf { it.isNotBlank() }

// 按原有层级打包许可材料，在所有变体合并 assets 之前同步。
val noticeAssets = layout.buildDirectory.dir("generated/notices").get().asFile
val collectNotices by tasks.registering(Sync::class) {
    val repo = rootProject.projectDir.parentFile
    from(repo) {
        include("LICENSE", "THIRD_PARTY_NOTICES.md", "third_party/**")
        exclude("**/.DS_Store")
        into("licenses")
    }
    into(noticeAssets)
    doFirst {
        for (path in listOf("LICENSE", "THIRD_PARTY_NOTICES.md", "third_party/go/README.md",
                            "third_party/android/README.md", "third_party/assets/README.md")) {
            check(repo.resolve(path).isFile) { "Missing distribution notice: $path" }
        }
    }
}

tasks.named("preBuild") { dependsOn(collectNotices) }

android {
    sourceSets.getByName("main").assets.directories.add(noticeAssets.absolutePath)
    namespace = "com.chuyuuuu.rill"
    compileSdk {
        version = release(36) {
            minorApiLevel = 1
        }
    }

    defaultConfig {
        applicationId = "com.chuyuuuu.rill"
        minSdk = 26
        targetSdk = 36
        versionCode = 115
        versionName = "1.1.2-beta"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64")
        }
    }

    signingConfigs {
        val storePath = signingProp("storeFile", "RILL_STORE_FILE")
        val storePass = signingProp("storePassword", "RILL_STORE_PASSWORD")
        val alias = signingProp("keyAlias", "RILL_KEY_ALIAS")
        val keyPass = signingProp("keyPassword", "RILL_KEY_PASSWORD")
        if (storePath != null && storePass != null && alias != null && keyPass != null) {
            create("release") {
                storeFile = file(storePath)
                storePassword = storePass
                keyAlias = alias
                keyPassword = keyPass
                enableV1Signing = true
                enableV2Signing = true
                enableV3Signing = true
            }
        }
    }

    buildTypes {
        release {
            signingConfig = signingConfigs.findByName("release")
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
        debug {
            applicationIdSuffix = ".debug"
            versionNameSuffix = "-debug"
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    packaging {
        jniLibs {
            // Required so Android extracts librillcore.so into nativeLibraryDir with exec permissions.
            useLegacyPackaging = true
        }
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }
}

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.androidx.activity.compose)

    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.ui)
    implementation(libs.androidx.ui.graphics)
    implementation(libs.androidx.ui.tooling.preview)
    implementation(libs.androidx.material3)
    implementation(libs.androidx.material.icons.extended)
    debugImplementation(libs.androidx.ui.tooling)

    implementation(libs.kotlinx.coroutines.android)
    implementation(libs.zxing.core)
    implementation(libs.zxing.android.embedded) {
        isTransitive = true
    }

    testImplementation(libs.junit)
    testImplementation(libs.org.json)
}

tasks.register<Exec>("buildGoCore") {
    group = "rill"
    description = "Compile pure-Go cmd/rill-android core binaries into app/src/main/jniLibs"
    workingDir = rootProject.projectDir.parentFile
    commandLine("bash", "${rootProject.projectDir}/scripts/build-core.sh")
}
