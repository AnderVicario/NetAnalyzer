import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.Properties

fun runGit(vararg args: String): String {
    return try {
        val process = ProcessBuilder(listOf("git") + args)
            .redirectErrorStream(true)
            .start()
        process.inputStream.bufferedReader().use { it.readText().trim() }
    } catch (e: Exception) {
        ""
    }
}

val commitDate = runGit("log", "-1", "--format=%cd", "--date=iso")
val commitCount = runGit("rev-list", "--count", "HEAD").toIntOrNull() ?: 1

// Parseamos la fecha ISO de Git → "2026-12-28 00:11:46 +0100"
val sdfInput = SimpleDateFormat("yyyy-MM-dd HH:mm:ss Z", Locale.US)
val sdfOutputYear = SimpleDateFormat("yy", Locale.US)
val sdfOutputMonth = SimpleDateFormat("MM", Locale.US)

val date = try {
    sdfInput.parse(commitDate)
} catch (e: Exception) {
    Date()
} ?: Date()

val year = sdfOutputYear.format(date)
val month = sdfOutputMonth.format(date)

val localProperties = Properties()
val localPropertiesFile = rootProject.file("local.properties")
if (localPropertiesFile.exists()) {
    localPropertiesFile.inputStream().use { input ->
        localProperties.load(input)
    }
}

plugins {
    alias(libs.plugins.android.application)
}

android {
    namespace = "com.av19.netanalyzer"
    compileSdk {
        version = release(37)
    }

    defaultConfig {
        applicationId = "com.av19.netanalyzer"
        minSdk = 24
        targetSdk = 37
        versionName = "$year.$month.$commitCount"
        // VersionCode derivado de YYMM + total de commits (ej: 26120138)
        versionCode = year.toInt() * 1_000_000 + month.toInt() * 10_000 + commitCount

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    buildFeatures {
        buildConfig = true
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }

    sourceSets {
        getByName("androidTest") {
            assets.srcDir(layout.buildDirectory.dir("generated/labAssets"))
        }
    }

    testOptions {
        unitTests.isIncludeAndroidResources = true
    }
}

val syncLabBenchmarkAssets by tasks.registering(Sync::class) {
    from(rootProject.file("docker-lab/ground_truth.json"))
    from(rootProject.file("docker-lab/profiles")) {
        include("*.json")
    }
    into(layout.buildDirectory.dir("generated/labAssets/lab"))
}

tasks.matching {
    it.name.contains("AndroidTestAssets")
}.configureEach {
    dependsOn(syncLabBenchmarkAssets)
}

dependencies {
    implementation(libs.appcompat)
    implementation(libs.material)
    implementation(libs.activity)
    implementation(libs.constraintlayout)
    implementation(libs.billing)
    implementation(libs.okhttp)
    implementation(libs.jsch)
    implementation(libs.json)
    implementation(libs.gson)
    implementation(libs.material.icons.extended)
    testImplementation(libs.junit)
    testImplementation(libs.robolectric)
    androidTestImplementation(libs.ext.junit)
    androidTestImplementation(libs.espresso.core)
}