// Builds PasskeysWindows.dll: the Kotlin/Native WindowsPasskeyClient exported
// as JNI entry points, so JvmPasskeyClient on Windows runs the very same
// ceremony code as a native Windows app. Not published: the DLL is committed
// into :passkeys's JVM resources by syncWindowsJniDll (cross-compiles from any
// host; Kotlin/Native ships the MinGW toolchain).

import org.jetbrains.kotlin.gradle.plugin.mpp.NativeBuildType

plugins {
    alias(libs.plugins.kotlin.multiplatform)
}

// jni.h comes from the JDK running Gradle; jni_md.h is this module's
// Windows variant, because the host JDK only ships its own platform's.
val jniIncludeDir: File =
    providers
        .gradleProperty("jniIncludeDir")
        .map(::File)
        .getOrElse(File(System.getProperty("java.home"), "include"))

kotlin {
    mingwX64 {
        compilations.getByName("main").cinterops.create("jni") {
            defFile(project.file("src/nativeInterop/cinterop/jni.def"))
            packageName("jni")
            includeDirs(jniIncludeDir, project.file("src/nativeInterop/cinterop/win32"))
        }
        binaries.sharedLib("PasskeysWindows", listOf(NativeBuildType.RELEASE))
    }

    sourceSets {
        mingwX64Main.dependencies {
            implementation(project(":passkeys"))
            implementation(libs.kotlinx.coroutines.core)
            implementation(libs.kotlinx.serialization.json)
        }
    }
}

// Copies the release DLL next to the macOS dylibs in :passkeys's JVM
// resources. Run it after changing the Windows client, and commit the result.
val syncWindowsJniDll by tasks.registering(Copy::class) {
    val sharedLib = kotlin.mingwX64().binaries.getSharedLib("PasskeysWindows", NativeBuildType.RELEASE)
    from(sharedLib.linkTaskProvider.map { it.outputFile.get() })
    include("PasskeysWindows.dll")
    into(rootProject.file("passkeys/src/jvmMain/resources/passkeys/native/windows-x86-64"))
}
