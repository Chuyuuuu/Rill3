# Android third-party notices for Rill/3 v1.1.1-alpha

The Android app uses the 45 AARs and 13 JARs below on its Gradle `releaseRuntimeClasspath`. The list covers direct and transitive release inputs, including compatibility artifacts. Code and resource shrinking can remove unused parts. Test libraries, debug tooling, lint checks and the Compose inspection agent are outside this list. The separate Go notices cover `librillcore.so`.

Each artifact declares the [Apache License, Version 2.0](Apache-2.0.txt) in its POM or parent POM. Embedded components with additional terms are listed below. The [copyright index](COPYRIGHTS.txt) retains the distinct upstream copyright lines for each artifact. The [SHA-256 inventory](ARTIFACTS.txt) identifies the runtime artifacts and their published source archives.

## Embedded components and notices

- **AndroidX and Jetpack Compose.** The Android Open Source Project and contributors. The [AndroidX source tree](https://android.googlesource.com/platform/frameworks/support/) includes the Material icons used in Compose. Compose Runtime 1.7.5 includes JetBrains' `kotlinx.collections.immutable` code. The Compose UI graphics parser credits [fast_float](https://github.com/fastfloat/fast_float) and [fast_double_parser](https://github.com/lemire/fast_double_parser) under Apache 2.0.
- **AndroidX Graphics Path 1.0.1.** The AndroidX AAR supplies `libandroidx.graphics.path.so` for `arm64-v8a`, `armeabi-v7a` and `x86_64`. The [native sources](https://android.googlesource.com/platform/frameworks/support/+/8a05a22af450d589ef911d772a001a49dcb05b71/graphics/graphics-path/src/main/cpp/) carry Android Open Source Project copyrights from 2006 and 2022 under Apache 2.0.
- **AndroidX Emoji2 1.3.0.** The AAR contains a relocated [FlatBuffers Java 1.12.0](https://repo.maven.apache.org/maven2/com/google/flatbuffers/flatbuffers-java/1.12.0/flatbuffers-java-1.12.0-sources.jar) runtime in `libs/repackaged.jar`. Its `Constants` class identifies version 1.12.0. The [Protocol Buffers BSD notice and disclaimer](Protocol-Buffers-BSD.txt) come from the [Utf8Safe.java header](https://github.com/google/flatbuffers/blob/v1.12.0/java/com/google/flatbuffers/Utf8Safe.java).
- **Kotlin standard library 2.2.10.** See the [Kotlin copyright](Kotlin-COPYRIGHT.txt) and [upstream component list](https://github.com/JetBrains/kotlin/blob/v2.2.10/license/README.md). Collections incorporate GWT code © 2007–08 Google Inc. JVM unsigned arithmetic incorporates Guava code © 2011 The Guava Authors. Both use Apache 2.0. The time implementation includes [ThreeTenBP under BSD terms](ThreeTenBP-BSD.txt), and JVM math includes [Boost under the Boost Software License 1.0](Boost-1.0.txt). These texts come from [Kotlin's third-party license directory](https://github.com/JetBrains/kotlin/tree/v2.2.10/license/third_party). The [Kotlin compiler NOTICE](Kotlin-compiler-NOTICE.txt) identifies the build tool. The app ships the standard library.
- **Kotlin coroutines 1.9.0.** The Android and JVM libraries share the [upstream license and copyright](https://github.com/Kotlin/kotlinx.coroutines/blob/1.9.0/LICENSE.txt).
- **ZXing Core 3.5.3 and JourneyApps ZXing Android Embedded 4.3.0.** The [complete ZXing NOTICE](ZXing-NOTICE.txt) reproduces the [upstream attributions](https://github.com/zxing/zxing/blob/zxing-3.5.3/NOTICE) for Barcode4J and JCommander. JCommander appears only in that upstream notice. The [JourneyApps library](https://github.com/journeyapps/zxing-android-embedded/tree/v4.3.0) supplies the scanner and `res/raw/zxing_beep.ogg`. Its [COPYING file](https://github.com/journeyapps/zxing-android-embedded/blob/v4.3.0/COPYING) uses Apache 2.0. The copyright index preserves the incomplete year printed in its README.
- **Parent license declarations.** Guava ListenableFuture 1.0 inherits [guava-parent 26.0-android](https://repo.maven.apache.org/maven2/com/google/guava/guava-parent/26.0-android/guava-parent-26.0-android.pom), and ZXing Core inherits [zxing-parent 3.5.3](https://repo.maven.apache.org/maven2/com/google/zxing/zxing-parent/3.5.3/zxing-parent-3.5.3.pom).

## Source distribution

The Gradle 9.2.1 Wrapper JAR and launch scripts in `android/` use Apache 2.0. The JAR retains `META-INF/LICENSE` and matches the [published Wrapper checksum](https://services.gradle.org/distributions/gradle-9.2.1-wrapper.jar.sha256). These build files are separate from the app's runtime.

## Published Android package

`Rill-Android-universal.apk` for v1.1.1-alpha has SHA-256 `3eb78cde31c8b25104c154feb748c10a0e81738a993ac5feeb4d83ad68c63998`. This notice accompanies the original signed package.

All 46 `META-INF/*.version` entries match the resolved AARs and JARs byte for byte. One entry, `androidx.arch.core_core-runtime.version`, contains the upstream build placeholder. Its version and the versions of 12 artifacts without markers come from Gradle resolution. The table below lists byte-for-byte matches between APK entries and AAR contents. These checks do not establish which individual classes survived shrinking.

| APK entry | SHA-256 |
| --- | --- |
| `lib/arm64-v8a/libandroidx.graphics.path.so` | `41e9a793c43a0f4fddb19e33f346bace464f30f888ba7b9eaf96294ea115bfb6` |
| `lib/armeabi-v7a/libandroidx.graphics.path.so` | `41399eba6fc2a60f6f14642375c1824f3cf25eb8fec7397d753730a3ceda3e2b` |
| `lib/x86_64/libandroidx.graphics.path.so` | `4e56c996f13670e70082658de7880c4020eabf4f25e43387f88ed78a713fc9f0` |
| `res/E5.ogg` | `9bd6f5856d9162d4a41c016976edc4bfc2dfbbff9d98f05a362a50fa678dd5bc` |

## Runtime artifacts

### Direct dependencies and the Kotlin standard library

| Group and artifact | Version | Type | Upstream |
| --- | --- | --- | --- |
| `androidx.activity:activity-compose` | 1.10.0 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/activity/activity-compose/1.10.0/activity-compose-1.10.0.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/activity/activity-compose/1.10.0/activity-compose-1.10.0-sources.jar) |
| `androidx.compose.material3:material3-android` | 1.3.1 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/compose/material3/material3-android/1.3.1/material3-android-1.3.1.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/compose/material3/material3-android/1.3.1/material3-android-1.3.1-sources.jar) |
| `androidx.compose.material:material-icons-extended-android` | 1.7.5 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/compose/material/material-icons-extended-android/1.7.5/material-icons-extended-android-1.7.5.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/compose/material/material-icons-extended-android/1.7.5/material-icons-extended-android-1.7.5-sources.jar) |
| `androidx.compose.ui:ui-android` | 1.7.5 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/compose/ui/ui-android/1.7.5/ui-android-1.7.5.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/compose/ui/ui-android/1.7.5/ui-android-1.7.5-sources.jar) |
| `androidx.compose.ui:ui-graphics-android` | 1.7.5 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/compose/ui/ui-graphics-android/1.7.5/ui-graphics-android-1.7.5.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/compose/ui/ui-graphics-android/1.7.5/ui-graphics-android-1.7.5-sources.jar) |
| `androidx.compose.ui:ui-tooling-preview-android` | 1.7.5 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/compose/ui/ui-tooling-preview-android/1.7.5/ui-tooling-preview-android-1.7.5.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/compose/ui/ui-tooling-preview-android/1.7.5/ui-tooling-preview-android-1.7.5-sources.jar) |
| `androidx.core:core-ktx` | 1.15.0 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/core/core-ktx/1.15.0/core-ktx-1.15.0.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/core/core-ktx/1.15.0/core-ktx-1.15.0-sources.jar) |
| `androidx.lifecycle:lifecycle-runtime-compose-android` | 2.8.7 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/lifecycle/lifecycle-runtime-compose-android/2.8.7/lifecycle-runtime-compose-android-2.8.7.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/lifecycle/lifecycle-runtime-compose-android/2.8.7/lifecycle-runtime-compose-android-2.8.7-sources.jar) |
| `androidx.lifecycle:lifecycle-runtime-ktx-android` | 2.8.7 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/lifecycle/lifecycle-runtime-ktx-android/2.8.7/lifecycle-runtime-ktx-android-2.8.7.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/lifecycle/lifecycle-runtime-ktx-android/2.8.7/lifecycle-runtime-ktx-android-2.8.7-sources.jar) |
| `androidx.lifecycle:lifecycle-viewmodel-compose-android` | 2.8.7 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/lifecycle/lifecycle-viewmodel-compose-android/2.8.7/lifecycle-viewmodel-compose-android-2.8.7.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/lifecycle/lifecycle-viewmodel-compose-android/2.8.7/lifecycle-viewmodel-compose-android-2.8.7-sources.jar) |
| `com.google.zxing:core` | 3.5.3 | JAR | [POM](https://repo.maven.apache.org/maven2/com/google/zxing/core/3.5.3/core-3.5.3.pom) · [Sources](https://repo.maven.apache.org/maven2/com/google/zxing/core/3.5.3/core-3.5.3-sources.jar) |
| `com.journeyapps:zxing-android-embedded` | 4.3.0 | AAR | [POM](https://repo.maven.apache.org/maven2/com/journeyapps/zxing-android-embedded/4.3.0/zxing-android-embedded-4.3.0.pom) · [Sources](https://repo.maven.apache.org/maven2/com/journeyapps/zxing-android-embedded/4.3.0/zxing-android-embedded-4.3.0-sources.jar) |
| `org.jetbrains.kotlin:kotlin-stdlib` | 2.2.10 | JAR | [POM](https://repo.maven.apache.org/maven2/org/jetbrains/kotlin/kotlin-stdlib/2.2.10/kotlin-stdlib-2.2.10.pom) · [Sources](https://repo.maven.apache.org/maven2/org/jetbrains/kotlin/kotlin-stdlib/2.2.10/kotlin-stdlib-2.2.10-sources.jar) |
| `org.jetbrains.kotlinx:kotlinx-coroutines-android` | 1.9.0 | JAR | [POM](https://repo.maven.apache.org/maven2/org/jetbrains/kotlinx/kotlinx-coroutines-android/1.9.0/kotlinx-coroutines-android-1.9.0.pom) · [Sources](https://repo.maven.apache.org/maven2/org/jetbrains/kotlinx/kotlinx-coroutines-android/1.9.0/kotlinx-coroutines-android-1.9.0-sources.jar) |

### Transitive dependencies

| Group and artifact | Version | Type | Upstream |
| --- | --- | --- | --- |
| `androidx.activity:activity-ktx` | 1.10.0 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/activity/activity-ktx/1.10.0/activity-ktx-1.10.0.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/activity/activity-ktx/1.10.0/activity-ktx-1.10.0-sources.jar) |
| `androidx.activity:activity` | 1.10.0 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/activity/activity/1.10.0/activity-1.10.0.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/activity/activity/1.10.0/activity-1.10.0-sources.jar) |
| `androidx.annotation:annotation-experimental` | 1.4.1 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/annotation/annotation-experimental/1.4.1/annotation-experimental-1.4.1.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/annotation/annotation-experimental/1.4.1/annotation-experimental-1.4.1-sources.jar) |
| `androidx.annotation:annotation-jvm` | 1.8.1 | JAR | [POM](https://dl.google.com/dl/android/maven2/androidx/annotation/annotation-jvm/1.8.1/annotation-jvm-1.8.1.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/annotation/annotation-jvm/1.8.1/annotation-jvm-1.8.1-sources.jar) |
| `androidx.arch.core:core-common` | 2.2.0 | JAR | [POM](https://dl.google.com/dl/android/maven2/androidx/arch/core/core-common/2.2.0/core-common-2.2.0.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/arch/core/core-common/2.2.0/core-common-2.2.0-sources.jar) |
| `androidx.arch.core:core-runtime` | 2.2.0 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/arch/core/core-runtime/2.2.0/core-runtime-2.2.0.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/arch/core/core-runtime/2.2.0/core-runtime-2.2.0-sources.jar) |
| `androidx.autofill:autofill` | 1.0.0 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/autofill/autofill/1.0.0/autofill-1.0.0.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/autofill/autofill/1.0.0/autofill-1.0.0-sources.jar) |
| `androidx.collection:collection-jvm` | 1.4.4 | JAR | [POM](https://dl.google.com/dl/android/maven2/androidx/collection/collection-jvm/1.4.4/collection-jvm-1.4.4.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/collection/collection-jvm/1.4.4/collection-jvm-1.4.4-sources.jar) |
| `androidx.collection:collection-ktx` | 1.4.4 | JAR | [POM](https://dl.google.com/dl/android/maven2/androidx/collection/collection-ktx/1.4.4/collection-ktx-1.4.4.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/collection/collection-ktx/1.4.4/collection-ktx-1.4.4-sources.jar) |
| `androidx.compose.animation:animation-android` | 1.7.5 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/compose/animation/animation-android/1.7.5/animation-android-1.7.5.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/compose/animation/animation-android/1.7.5/animation-android-1.7.5-sources.jar) |
| `androidx.compose.animation:animation-core-android` | 1.7.5 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/compose/animation/animation-core-android/1.7.5/animation-core-android-1.7.5.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/compose/animation/animation-core-android/1.7.5/animation-core-android-1.7.5-sources.jar) |
| `androidx.compose.foundation:foundation-android` | 1.7.5 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/compose/foundation/foundation-android/1.7.5/foundation-android-1.7.5.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/compose/foundation/foundation-android/1.7.5/foundation-android-1.7.5-sources.jar) |
| `androidx.compose.foundation:foundation-layout-android` | 1.7.5 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/compose/foundation/foundation-layout-android/1.7.5/foundation-layout-android-1.7.5.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/compose/foundation/foundation-layout-android/1.7.5/foundation-layout-android-1.7.5-sources.jar) |
| `androidx.compose.material:material-icons-core-android` | 1.7.5 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/compose/material/material-icons-core-android/1.7.5/material-icons-core-android-1.7.5.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/compose/material/material-icons-core-android/1.7.5/material-icons-core-android-1.7.5-sources.jar) |
| `androidx.compose.material:material-ripple-android` | 1.7.5 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/compose/material/material-ripple-android/1.7.5/material-ripple-android-1.7.5.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/compose/material/material-ripple-android/1.7.5/material-ripple-android-1.7.5-sources.jar) |
| `androidx.compose.runtime:runtime-android` | 1.7.5 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/compose/runtime/runtime-android/1.7.5/runtime-android-1.7.5.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/compose/runtime/runtime-android/1.7.5/runtime-android-1.7.5-sources.jar) |
| `androidx.compose.runtime:runtime-saveable-android` | 1.7.5 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/compose/runtime/runtime-saveable-android/1.7.5/runtime-saveable-android-1.7.5.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/compose/runtime/runtime-saveable-android/1.7.5/runtime-saveable-android-1.7.5-sources.jar) |
| `androidx.compose.ui:ui-geometry-android` | 1.7.5 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/compose/ui/ui-geometry-android/1.7.5/ui-geometry-android-1.7.5.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/compose/ui/ui-geometry-android/1.7.5/ui-geometry-android-1.7.5-sources.jar) |
| `androidx.compose.ui:ui-text-android` | 1.7.5 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/compose/ui/ui-text-android/1.7.5/ui-text-android-1.7.5.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/compose/ui/ui-text-android/1.7.5/ui-text-android-1.7.5-sources.jar) |
| `androidx.compose.ui:ui-unit-android` | 1.7.5 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/compose/ui/ui-unit-android/1.7.5/ui-unit-android-1.7.5.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/compose/ui/ui-unit-android/1.7.5/ui-unit-android-1.7.5-sources.jar) |
| `androidx.compose.ui:ui-util-android` | 1.7.5 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/compose/ui/ui-util-android/1.7.5/ui-util-android-1.7.5.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/compose/ui/ui-util-android/1.7.5/ui-util-android-1.7.5-sources.jar) |
| `androidx.concurrent:concurrent-futures` | 1.1.0 | JAR | [POM](https://dl.google.com/dl/android/maven2/androidx/concurrent/concurrent-futures/1.1.0/concurrent-futures-1.1.0.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/concurrent/concurrent-futures/1.1.0/concurrent-futures-1.1.0-sources.jar) |
| `androidx.core:core` | 1.15.0 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/core/core/1.15.0/core-1.15.0.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/core/core/1.15.0/core-1.15.0-sources.jar) |
| `androidx.customview:customview-poolingcontainer` | 1.0.0 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/customview/customview-poolingcontainer/1.0.0/customview-poolingcontainer-1.0.0.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/customview/customview-poolingcontainer/1.0.0/customview-poolingcontainer-1.0.0-sources.jar) |
| `androidx.emoji2:emoji2` | 1.3.0 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/emoji2/emoji2/1.3.0/emoji2-1.3.0.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/emoji2/emoji2/1.3.0/emoji2-1.3.0-sources.jar) |
| `androidx.graphics:graphics-path` | 1.0.1 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/graphics/graphics-path/1.0.1/graphics-path-1.0.1.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/graphics/graphics-path/1.0.1/graphics-path-1.0.1-sources.jar) |
| `androidx.interpolator:interpolator` | 1.0.0 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/interpolator/interpolator/1.0.0/interpolator-1.0.0.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/interpolator/interpolator/1.0.0/interpolator-1.0.0-sources.jar) |
| `androidx.lifecycle:lifecycle-common-java8` | 2.8.7 | JAR | [POM](https://dl.google.com/dl/android/maven2/androidx/lifecycle/lifecycle-common-java8/2.8.7/lifecycle-common-java8-2.8.7.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/lifecycle/lifecycle-common-java8/2.8.7/lifecycle-common-java8-2.8.7-sources.jar) |
| `androidx.lifecycle:lifecycle-common-jvm` | 2.8.7 | JAR | [POM](https://dl.google.com/dl/android/maven2/androidx/lifecycle/lifecycle-common-jvm/2.8.7/lifecycle-common-jvm-2.8.7.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/lifecycle/lifecycle-common-jvm/2.8.7/lifecycle-common-jvm-2.8.7-sources.jar) |
| `androidx.lifecycle:lifecycle-livedata-core` | 2.8.7 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/lifecycle/lifecycle-livedata-core/2.8.7/lifecycle-livedata-core-2.8.7.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/lifecycle/lifecycle-livedata-core/2.8.7/lifecycle-livedata-core-2.8.7-sources.jar) |
| `androidx.lifecycle:lifecycle-process` | 2.8.7 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/lifecycle/lifecycle-process/2.8.7/lifecycle-process-2.8.7.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/lifecycle/lifecycle-process/2.8.7/lifecycle-process-2.8.7-sources.jar) |
| `androidx.lifecycle:lifecycle-runtime-android` | 2.8.7 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/lifecycle/lifecycle-runtime-android/2.8.7/lifecycle-runtime-android-2.8.7.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/lifecycle/lifecycle-runtime-android/2.8.7/lifecycle-runtime-android-2.8.7-sources.jar) |
| `androidx.lifecycle:lifecycle-viewmodel-android` | 2.8.7 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/lifecycle/lifecycle-viewmodel-android/2.8.7/lifecycle-viewmodel-android-2.8.7.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/lifecycle/lifecycle-viewmodel-android/2.8.7/lifecycle-viewmodel-android-2.8.7-sources.jar) |
| `androidx.lifecycle:lifecycle-viewmodel-ktx` | 2.8.7 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/lifecycle/lifecycle-viewmodel-ktx/2.8.7/lifecycle-viewmodel-ktx-2.8.7.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/lifecycle/lifecycle-viewmodel-ktx/2.8.7/lifecycle-viewmodel-ktx-2.8.7-sources.jar) |
| `androidx.lifecycle:lifecycle-viewmodel-savedstate` | 2.8.7 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/lifecycle/lifecycle-viewmodel-savedstate/2.8.7/lifecycle-viewmodel-savedstate-2.8.7.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/lifecycle/lifecycle-viewmodel-savedstate/2.8.7/lifecycle-viewmodel-savedstate-2.8.7-sources.jar) |
| `androidx.profileinstaller:profileinstaller` | 1.4.0 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/profileinstaller/profileinstaller/1.4.0/profileinstaller-1.4.0.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/profileinstaller/profileinstaller/1.4.0/profileinstaller-1.4.0-sources.jar) |
| `androidx.savedstate:savedstate-ktx` | 1.2.1 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/savedstate/savedstate-ktx/1.2.1/savedstate-ktx-1.2.1.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/savedstate/savedstate-ktx/1.2.1/savedstate-ktx-1.2.1-sources.jar) |
| `androidx.savedstate:savedstate` | 1.2.1 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/savedstate/savedstate/1.2.1/savedstate-1.2.1.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/savedstate/savedstate/1.2.1/savedstate-1.2.1-sources.jar) |
| `androidx.startup:startup-runtime` | 1.1.1 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/startup/startup-runtime/1.1.1/startup-runtime-1.1.1.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/startup/startup-runtime/1.1.1/startup-runtime-1.1.1-sources.jar) |
| `androidx.tracing:tracing` | 1.2.0 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/tracing/tracing/1.2.0/tracing-1.2.0.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/tracing/tracing/1.2.0/tracing-1.2.0-sources.jar) |
| `androidx.versionedparcelable:versionedparcelable` | 1.1.1 | AAR | [POM](https://dl.google.com/dl/android/maven2/androidx/versionedparcelable/versionedparcelable/1.1.1/versionedparcelable-1.1.1.pom) · [Sources](https://dl.google.com/dl/android/maven2/androidx/versionedparcelable/versionedparcelable/1.1.1/versionedparcelable-1.1.1-sources.jar) |
| `com.google.guava:listenablefuture` | 1.0 | JAR | [POM](https://repo.maven.apache.org/maven2/com/google/guava/listenablefuture/1.0/listenablefuture-1.0.pom) · [Sources](https://repo.maven.apache.org/maven2/com/google/guava/listenablefuture/1.0/listenablefuture-1.0-sources.jar) |
| `org.jetbrains.kotlinx:kotlinx-coroutines-core-jvm` | 1.9.0 | JAR | [POM](https://repo.maven.apache.org/maven2/org/jetbrains/kotlinx/kotlinx-coroutines-core-jvm/1.9.0/kotlinx-coroutines-core-jvm-1.9.0.pom) · [Sources](https://repo.maven.apache.org/maven2/org/jetbrains/kotlinx/kotlinx-coroutines-core-jvm/1.9.0/kotlinx-coroutines-core-jvm-1.9.0-sources.jar) |
| `org.jetbrains:annotations` | 23.0.0 | JAR | [POM](https://repo.maven.apache.org/maven2/org/jetbrains/annotations/23.0.0/annotations-23.0.0.pom) · [Sources](https://repo.maven.apache.org/maven2/org/jetbrains/annotations/23.0.0/annotations-23.0.0-sources.jar) |

### Version constraints and platform variants

These resolved coordinates supply constraints or select platform artifacts. The files above account for their runtime code.

- `androidx.annotation:annotation:1.8.1`
- `androidx.collection:collection:1.4.4`
- `androidx.compose.animation:animation-core:1.7.5`
- `androidx.compose.animation:animation:1.7.5`
- `androidx.compose.foundation:foundation-layout:1.7.5`
- `androidx.compose.foundation:foundation:1.7.5`
- `androidx.compose.material3:material3:1.3.1`
- `androidx.compose.material:material-icons-core:1.7.5`
- `androidx.compose.material:material-icons-extended:1.7.5`
- `androidx.compose.material:material-ripple:1.7.5`
- `androidx.compose.runtime:runtime-saveable:1.7.5`
- `androidx.compose.runtime:runtime:1.7.5`
- `androidx.compose.ui:ui-geometry:1.7.5`
- `androidx.compose.ui:ui-graphics:1.7.5`
- `androidx.compose.ui:ui-text:1.7.5`
- `androidx.compose.ui:ui-tooling-preview:1.7.5`
- `androidx.compose.ui:ui-unit:1.7.5`
- `androidx.compose.ui:ui-util:1.7.5`
- `androidx.compose.ui:ui:1.7.5`
- `androidx.compose:compose-bom:2024.10.01`
- `androidx.lifecycle:lifecycle-common:2.8.7`
- `androidx.lifecycle:lifecycle-runtime-compose:2.8.7`
- `androidx.lifecycle:lifecycle-runtime-ktx:2.8.7`
- `androidx.lifecycle:lifecycle-runtime:2.8.7`
- `androidx.lifecycle:lifecycle-viewmodel-compose:2.8.7`
- `androidx.lifecycle:lifecycle-viewmodel:2.8.7`
- `org.jetbrains.kotlin:kotlin-stdlib-common:2.2.10`
- `org.jetbrains.kotlinx:kotlinx-coroutines-bom:1.9.0`
- `org.jetbrains.kotlinx:kotlinx-coroutines-core:1.9.0`
