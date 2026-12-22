// Package main builds libwgbridge.so for the Android app: the chain engine (internal/chain: tailnet exit node,
// WireGuard over a gVisor netstack, proxy) behind a local SOCKS5 front (engine.go, internal/front), and the tailnet
// node (tailnet.go). The app owns the only VpnService; nothing here touches a TUN.
package main

/*
#cgo LDFLAGS: -llog
#include <jni.h>
#include <stdlib.h>

static const char* rp_get(JNIEnv* env, jstring s) { return (*env)->GetStringUTFChars(env, s, NULL); }
static void rp_rel(JNIEnv* env, jstring s, const char* c) { (*env)->ReleaseStringUTFChars(env, s, c); }
static jstring rp_new(JNIEnv* env, const char* c) { return (*env)->NewStringUTF(env, c); }
*/
import "C"

import (
	"unsafe"

	"resproxy/wgbridge/internal/jniutf"
)

func goStr(env *C.JNIEnv, s C.jstring) string {
	c := C.rp_get(env, s)
	defer C.rp_rel(env, s, c)
	return jniutf.Standard(C.GoString(c))
}

func jStr(env *C.JNIEnv, s string) C.jstring {
	c := C.CString(jniutf.Modified(s))
	defer C.free(unsafe.Pointer(c))
	return C.rp_new(env, c)
}

func main() {}
