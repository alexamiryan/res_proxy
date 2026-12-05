package main

/*
#include <jni.h>
#include <android/log.h>
#include <stdlib.h>

static void rp_ts_log(const char* s) { __android_log_write(ANDROID_LOG_DEBUG, "ResProxyTS", s); }
*/
import "C"

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"unsafe"

	"resproxy/wgbridge/internal/tailnet"
)

// Tailnet node (JNI surface of dev.resproxy.net.Tailnet). Its own state and lock: the WireGuard chain's start/stop
// (repairs, rebuilds) never touches it.
// tsMu only guards the pointer, so the relay's per-connection lookups never wait for a node starting or logging out;
// tsLife serialises start / stop / logout.
var (
	tsLife sync.Mutex
	tsMu   sync.Mutex
	tsNode *tailnet.Node
)

// takeNode removes the current node (if any) from use and returns it.
func takeNode() *tailnet.Node {
	tsMu.Lock()
	defer tsMu.Unlock()
	n := tsNode
	tsNode = nil
	return n
}

func tsLog(format string, args ...any) {
	c := C.CString(fmt.Sprintf(format, args...))
	C.rp_ts_log(c)
	C.free(unsafe.Pointer(c))
}

func parsePorts(csv string) []int {
	var out []int
	for _, p := range strings.Split(csv, ",") {
		if n, err := strconv.Atoi(strings.TrimSpace(p)); err == nil && n > 0 && n < 65536 {
			out = append(out, n)
		}
	}
	return out
}

//export Java_dev_resproxy_net_Tailnet_nativeStart
func Java_dev_resproxy_net_Tailnet_nativeStart(env *C.JNIEnv, cls C.jclass, dir, hostname, authKey, controlURL, stateKeyHex, localAddr, loopbackPorts C.jstring, acceptRoutes C.jboolean) C.jstring {
	cfg := tailnet.Config{
		Dir:           goStr(env, dir),
		Hostname:      goStr(env, hostname),
		AuthKey:       goStr(env, authKey),
		ControlURL:    goStr(env, controlURL),
		LocalAddr:     goStr(env, localAddr),
		LoopbackPorts: parsePorts(goStr(env, loopbackPorts)),
		AcceptRoutes:  acceptRoutes != 0,
		Logf:          tsLog,
	}
	key, err := hex.DecodeString(goStr(env, stateKeyHex))
	if err != nil || len(key) != 32 {
		return jStr(env, "invalid state key")
	}
	cfg.StateKey = key
	tsLife.Lock()
	defer tsLife.Unlock()
	if old := takeNode(); old != nil {
		old.Close()
	}
	n, err := tailnet.Start(cfg)
	if err != nil {
		return jStr(env, err.Error())
	}
	tsMu.Lock()
	tsNode = n
	tsMu.Unlock()
	return jStr(env, "")
}

//export Java_dev_resproxy_net_Tailnet_nativeStop
func Java_dev_resproxy_net_Tailnet_nativeStop(env *C.JNIEnv, cls C.jclass) {
	tsLife.Lock()
	defer tsLife.Unlock()
	if n := takeNode(); n != nil {
		n.Close()
	}
}

//export Java_dev_resproxy_net_Tailnet_nativeLogout
func Java_dev_resproxy_net_Tailnet_nativeLogout(env *C.JNIEnv, cls C.jclass) C.jstring {
	tsLife.Lock()
	defer tsLife.Unlock()
	n := takeNode()
	if n == nil {
		return jStr(env, "")
	}
	err := n.Logout()
	if err != nil {
		return jStr(env, err.Error())
	}
	return jStr(env, "")
}

func node() *tailnet.Node {
	tsMu.Lock()
	defer tsMu.Unlock()
	return tsNode
}

//export Java_dev_resproxy_net_Tailnet_nativeStatus
func Java_dev_resproxy_net_Tailnet_nativeStatus(env *C.JNIEnv, cls C.jclass) C.jstring {
	n := node()
	if n == nil {
		return jStr(env, "")
	}
	b, _ := json.Marshal(n.Status())
	return jStr(env, string(b))
}

//export Java_dev_resproxy_net_Tailnet_nativeIsTailnetHost
func Java_dev_resproxy_net_Tailnet_nativeIsTailnetHost(env *C.JNIEnv, cls C.jclass, host C.jstring) C.jboolean {
	n := node()
	if n == nil {
		return C.JNI_FALSE
	}
	if n.IsTailnetHost(goStr(env, host)) {
		return C.JNI_TRUE
	}
	return C.JNI_FALSE
}

// nativeLookup answers a DNS name: "" when it isn't a tailnet name, else "=" and the device's IPs, space-separated
// (just "=" for an unknown name under the MagicDNS suffix).
//
//export Java_dev_resproxy_net_Tailnet_nativeLookup
func Java_dev_resproxy_net_Tailnet_nativeLookup(env *C.JNIEnv, cls C.jclass, name C.jstring) C.jstring {
	n := node()
	if n == nil {
		return jStr(env, "")
	}
	ips, ok := n.Lookup(goStr(env, name))
	if !ok {
		return jStr(env, "")
	}
	out := make([]string, len(ips))
	for i, a := range ips {
		out[i] = a.String()
	}
	return jStr(env, "="+strings.Join(out, " "))
}

// nativeSocks returns "port:password" of the outbound SOCKS5 front, or "" when the node isn't running.
//
//export Java_dev_resproxy_net_Tailnet_nativeSocks
func Java_dev_resproxy_net_Tailnet_nativeSocks(env *C.JNIEnv, cls C.jclass) C.jstring {
	n := node()
	if n == nil {
		return jStr(env, "")
	}
	port, pass := n.Socks()
	return jStr(env, fmt.Sprintf("%d:%s", port, pass))
}

//export Java_dev_resproxy_net_Tailnet_nativeSetInterfaces
func Java_dev_resproxy_net_Tailnet_nativeSetInterfaces(env *C.JNIEnv, cls C.jclass, spec C.jstring) {
	tailnet.SetInterfaces(goStr(env, spec))
}

//export Java_dev_resproxy_net_Tailnet_nativeNetworkChanged
func Java_dev_resproxy_net_Tailnet_nativeNetworkChanged(env *C.JNIEnv, cls C.jclass) {
	if n := node(); n != nil {
		n.NetworkChanged()
	}
}

//export Java_dev_resproxy_net_Tailnet_nativeControlExchange
func Java_dev_resproxy_net_Tailnet_nativeControlExchange(env *C.JNIEnv, cls C.jclass, snapshot, id, result C.jstring) C.jstring {
	n := node()
	if n == nil {
		return jStr(env, "")
	}
	return jStr(env, n.ControlExchange(goStr(env, snapshot), goStr(env, id), goStr(env, result)))
}

//export Java_dev_resproxy_net_Tailnet_nativeControlLocations
func Java_dev_resproxy_net_Tailnet_nativeControlLocations(env *C.JNIEnv, cls C.jclass, catalog C.jstring) {
	if n := node(); n != nil {
		n.ControlLocations(goStr(env, catalog))
	}
}

//export Java_dev_resproxy_net_Tailnet_nativeSetControlEnabled
func Java_dev_resproxy_net_Tailnet_nativeSetControlEnabled(env *C.JNIEnv, cls C.jclass, enabled C.jboolean) {
	if n := node(); n != nil {
		// RPC failure must never fail the VPN; the app retries while enabled.
		_ = n.SetControlEnabled(enabled != C.JNI_FALSE)
	}
}
