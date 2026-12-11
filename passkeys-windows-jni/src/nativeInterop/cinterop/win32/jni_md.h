/*
 * The Windows definitions jni.h expects, for cross-compiling the JNI bridge
 * from a non-Windows host (whose JDK only ships its own jni_md.h). Windows is
 * LLP64: jint must be the 32-bit `long`, jlong the 64-bit `long long`.
 */
#ifndef _JAVASOFT_JNI_MD_H_
#define _JAVASOFT_JNI_MD_H_

#define JNIEXPORT __declspec(dllexport)
#define JNIIMPORT __declspec(dllimport)
#define JNICALL __stdcall

typedef long jint;
typedef long long jlong;
typedef signed char jbyte;

#endif
