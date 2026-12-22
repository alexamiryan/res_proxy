package main

/*
#include <jni.h>
#include <android/log.h>
#include <stdlib.h>

static void rp_ts_log(const char* s) { __android_log_write(ANDROID_LOG_DEBUG, "ResProxyTS", s); }
*/
import "C"

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"resproxy/wgbridge/internal/chain"
	"resproxy/wgbridge/internal/tailnet"
	"tailscale.com/net/netmon"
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
		ShareInbox:    true,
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

// dnsForwarder: the tailnet's nameservers for the light Direct VPN's DNS (keeps DoH connections between queries).
var dnsForwarder = chain.NewDNSForwarder(nodeExit{}, nil, false)

// nativeDnsQuery: the light Direct VPN with DNS "tailnet" (shared/FORMAT.md → Chains): one raw query (base64) answered
// from the node and the tailnet's nameservers, asked directly (the app is outside its VPN). "" = the tailnet has no
// nameserver for it or they didn't answer (the app asks the network's).
//
//export Java_dev_resproxy_net_Tailnet_nativeDnsQuery
func Java_dev_resproxy_net_Tailnet_nativeDnsQuery(env *C.JNIEnv, cls C.jclass, query C.jstring) C.jstring {
	q, err := base64.StdEncoding.DecodeString(goStr(env, query))
	if err != nil {
		return jStr(env, "")
	}
	resp, err := tailnet.AnswerDNS(context.Background(), node(), dnsForwarder, q)
	if err != nil {
		// No tailnet server for it, or the tailnet's servers didn't answer: the network's resolver answers instead
		// (light Direct never loses DNS).
		return jStr(env, "")
	}
	return jStr(env, base64.StdEncoding.EncodeToString(resp))
}

// nativeSetDefaultInterface: the underlying network's interface. netmon's default route on Android is only what the
// app reports; without it Wi-Fi ↔ cellular switches didn't count as major changes (no rebind, stale paths).
//
//export Java_dev_resproxy_net_Tailnet_nativeSetDefaultInterface
func Java_dev_resproxy_net_Tailnet_nativeSetDefaultInterface(env *C.JNIEnv, cls C.jclass, name C.jstring) {
	netmon.UpdateLastKnownDefaultRouteInterface(goStr(env, name))
}

//export Java_dev_resproxy_net_Tailnet_nativeNetworkChanged
func Java_dev_resproxy_net_Tailnet_nativeNetworkChanged(env *C.JNIEnv, cls C.jclass) {
	dnsForwarder.CloseIdle() // its DoH connections went with the old network
	if n := node(); n != nil {
		n.NetworkChanged()
	}
}

// Exit nodes (shared/FORMAT.md → Chains, EXIT hops): the list, this node's own exit-node setting (nothing in the
// tailnet changes), whether the route is up, and the round trip. The service owns the setting.

// nativeExitNodes: JSON {nodes: [...]} or {error}.
//
//export Java_dev_resproxy_net_Tailnet_nativeExitNodes
func Java_dev_resproxy_net_Tailnet_nativeExitNodes(env *C.JNIEnv, cls C.jclass) C.jstring {
	n := node()
	if n == nil {
		return jStr(env, `{"error":"The tailnet isn't running"}`)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	list, err := n.ExitNodes(ctx)
	if err != nil {
		b, _ := json.Marshal(map[string]string{"error": err.Error()})
		return jStr(env, string(b))
	}
	b, _ := json.Marshal(map[string]any{"nodes": list})
	return jStr(env, string(b))
}

// nativeSetExitNode sets the node's exit node ("" = none); returns the error text or "".
//
//export Java_dev_resproxy_net_Tailnet_nativeSetExitNode
func Java_dev_resproxy_net_Tailnet_nativeSetExitNode(env *C.JNIEnv, cls C.jclass, id C.jstring) C.jstring {
	n := node()
	if n == nil {
		return jStr(env, "The tailnet isn't running")
	}
	if err := n.SetExitNode(goStr(env, id)); err != nil {
		return jStr(env, err.Error())
	}
	return jStr(env, "")
}

//export Java_dev_resproxy_net_Tailnet_nativeExitReady
func Java_dev_resproxy_net_Tailnet_nativeExitReady(env *C.JNIEnv, cls C.jclass) C.jboolean {
	n := node()
	if n == nil {
		return C.JNI_FALSE
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if n.ExitReady(ctx) {
		return C.JNI_TRUE
	}
	return C.JNI_FALSE
}

// nativePingExit: the round trip to the exit node in ms, -1 = none.
//
//export Java_dev_resproxy_net_Tailnet_nativePingExit
func Java_dev_resproxy_net_Tailnet_nativePingExit(env *C.JNIEnv, cls C.jclass) C.jint {
	n := node()
	if n == nil {
		return -1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ms, err := n.PingExit(ctx)
	if err != nil {
		return -1
	}
	return C.jint(ms)
}

// nativeSendShare sends a resproxy://chain link to one of the user's devices; returns "" or the error.
//
//export Java_dev_resproxy_net_Tailnet_nativeSendShare
func Java_dev_resproxy_net_Tailnet_nativeSendShare(env *C.JNIEnv, cls C.jclass, peer, text C.jstring) C.jstring {
	n := node()
	if n == nil {
		return jStr(env, "The tailnet isn't running")
	}
	if err := n.SendShare(context.Background(), goStr(env, peer), goStr(env, text)); err != nil {
		return jStr(env, err.Error())
	}
	return jStr(env, "")
}

// nativeTakeShares returns the chains other devices sent (JSON list of {from, text, at}) and forgets them.
//
//export Java_dev_resproxy_net_Tailnet_nativeTakeShares
func Java_dev_resproxy_net_Tailnet_nativeTakeShares(env *C.JNIEnv, cls C.jclass) C.jstring {
	n := node()
	if n == nil {
		return jStr(env, "[]")
	}
	b, _ := json.Marshal(n.TakeShares())
	return jStr(env, string(b))
}

// Config push (shared/FORMAT.md → Config push). The payload holds secrets: never log it.

// nativeAcceptPushes opens the push window until the given unix ms (0 = close); returns "" or the error.
//
//export Java_dev_resproxy_net_Tailnet_nativeAcceptPushes
func Java_dev_resproxy_net_Tailnet_nativeAcceptPushes(env *C.JNIEnv, cls C.jclass, until C.jlong, name, platform C.jstring) C.jstring {
	n := node()
	if n == nil {
		return jStr(env, "The tailnet isn't running")
	}
	var t time.Time
	if until > 0 {
		t = time.UnixMilli(int64(until))
	}
	if err := n.AcceptPushes(t, goStr(env, name), goStr(env, platform)); err != nil {
		return jStr(env, err.Error())
	}
	return jStr(env, "")
}

// nativeTakePushes returns the configs other devices pushed (JSON list of {from, own, data, at}) and forgets them.
//
//export Java_dev_resproxy_net_Tailnet_nativeTakePushes
func Java_dev_resproxy_net_Tailnet_nativeTakePushes(env *C.JNIEnv, cls C.jclass) C.jstring {
	n := node()
	if n == nil {
		return jStr(env, "[]")
	}
	b, _ := json.Marshal(n.TakePushes())
	return jStr(env, string(b))
}

// nativePushTargets probes the tailnet for devices with an open push window (JSON list of PushTarget).
//
//export Java_dev_resproxy_net_Tailnet_nativePushTargets
func Java_dev_resproxy_net_Tailnet_nativePushTargets(env *C.JNIEnv, cls C.jclass) C.jstring {
	n := node()
	if n == nil {
		return jStr(env, "[]")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	t := n.FindPushTargets(ctx)
	if t == nil {
		t = []tailnet.PushTarget{}
	}
	b, _ := json.Marshal(t)
	return jStr(env, string(b))
}

// nativeSendPush sends a config payload to a device; returns "" or the error.
//
//export Java_dev_resproxy_net_Tailnet_nativeSendPush
func Java_dev_resproxy_net_Tailnet_nativeSendPush(env *C.JNIEnv, cls C.jclass, peer, data C.jstring) C.jstring {
	n := node()
	if n == nil {
		return jStr(env, "The tailnet isn't running")
	}
	if err := n.SendPush(context.Background(), goStr(env, peer), goStr(env, data)); err != nil {
		return jStr(env, err.Error())
	}
	return jStr(env, "")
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
