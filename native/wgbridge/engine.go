package main

/*
#include <jni.h>
*/
import "C"

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"sync"
	"time"

	"resproxy/wgbridge/internal/chain"
	"resproxy/wgbridge/internal/front"
)

// Chain engine (JNI surface of dev.resproxy.net.ChainEngine): the app's relay connects to the front (a SOCKS5 server
// on 127.0.0.1 that keeps its port) and the front dials through the current chain. Starting a chain replaces the
// previous one (its connections close); stopping leaves the front refusing everything.

var (
	engMu   sync.Mutex
	engFr   *front.Front
	engCh   *chain.Chain
	engRtt  time.Duration // EWMA of the proxy handshake time
	engRttN int
)

// nodeExit dials through whichever tailnet node runs now (it restarts on its own).
type nodeExit struct{}

func (nodeExit) DialExit(ctx context.Context, exitNode, network, addr string) (net.Conn, error) {
	n := node()
	if n == nil {
		return nil, chain.WithCode("exit", errors.New("the tailnet isn't running"))
	}
	c, err := n.DialExit(ctx, exitNode, network, addr)
	if err != nil {
		return nil, chain.WithCode("exit", err)
	}
	return c, nil
}

// TailnetDNSConfig / DialTailnet: the tailnet's DNS settings for chain DNS "tailnet" (chain.TailnetDNS).
func (nodeExit) TailnetDNSConfig() ([]string, map[string][]string) {
	if n := node(); n != nil {
		return n.TailnetDNSConfig()
	}
	return nil, nil
}

func (nodeExit) DialTailnet(ctx context.Context, addr string) (net.Conn, bool, error) {
	if n := node(); n != nil {
		return n.DialTailnet(ctx, addr)
	}
	return nil, false, nil
}

func recordRtt(d time.Duration) {
	engMu.Lock()
	defer engMu.Unlock()
	if engRttN == 0 {
		engRtt = d
	} else {
		engRtt = (engRtt*7 + d*3) / 10
	}
	engRttN++
}

func jsonStr(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// engineStart: {user, pass, spec: chain.Spec} → {port} or {error, code}.
func engineStart(raw string) string {
	var a struct {
		User string          `json:"user"`
		Pass string          `json:"pass"`
		Spec json.RawMessage `json:"spec"`
	}
	if err := json.Unmarshal([]byte(raw), &a); err != nil {
		return jsonStr(map[string]string{"error": err.Error()})
	}
	// "hops" must be there ([] = direct): a request that lost it must not become a direct chain.
	spec, err := chain.ParseSpec(a.Spec)
	if err != nil {
		return jsonStr(map[string]string{"error": err.Error()})
	}
	engMu.Lock()
	defer engMu.Unlock()
	if engFr != nil && !engFr.Matches(a.User, a.Pass) {
		engFr.Close()
		engFr = nil
	}
	if engFr == nil {
		f, err := front.Start(a.User, a.Pass)
		if err != nil {
			return jsonStr(map[string]string{"error": err.Error()})
		}
		engFr = f
	}
	// The old chain goes first: a second WireGuard device with the same key would fight the first.
	engFr.SetDialer(nil)
	if engCh != nil {
		engCh.Close()
		engCh = nil
	}
	engRtt, engRttN = 0, 0
	ch, err := chain.Build(spec, chain.Env{Exit: nodeExit{}, OnRtt: recordRtt})
	if err != nil {
		return jsonStr(map[string]any{"error": err.Error(), "code": chain.ErrorCode(err), "port": engFr.Port()})
	}
	engCh = ch
	engFr.SetDialer(ch)
	return jsonStr(map[string]any{"port": engFr.Port()})
}

func engineStop() {
	engMu.Lock()
	defer engMu.Unlock()
	if engFr != nil {
		engFr.SetDialer(nil)
	}
	if engCh != nil {
		engCh.Close()
		engCh = nil
	}
}

// Rule chains (site rules): built next to the default chain, dialled by the front under "<user>/<id>". shareVpn uses
// the default chain's WireGuard tunnel (one key on one server works for one tunnel only); the app rebuilds those after
// every default-chain rebuild, which closes that tunnel.
var engRules = map[string]*chain.Chain{}

// engineRuleChain: {id, shareVpn, hops, dns} → "" or the error.
func engineRuleChain(raw string) string {
	var a struct {
		ID       string `json:"id"`
		ShareVPN bool   `json:"shareVpn"`
	}
	if err := json.Unmarshal([]byte(raw), &a); err != nil {
		return err.Error()
	}
	spec, err := chain.ParseSpec([]byte(raw))
	if err != nil {
		return err.Error()
	}
	if a.ID == "" || strings.Contains(a.ID, "/") {
		return "bad chain id"
	}
	engMu.Lock()
	defer engMu.Unlock()
	if engFr == nil {
		return "the engine isn't running"
	}
	ruleStopLocked(a.ID)
	env := chain.Env{Exit: nodeExit{}}
	if a.ShareVPN {
		if engCh == nil || engCh.WG() == nil {
			return "the active chain's VPN isn't running"
		}
		env.SharedWG = engCh.WG()
	}
	ch, err := chain.Build(spec, env)
	if err != nil {
		return err.Error()
	}
	engRules[a.ID] = ch
	engFr.SetNamed(a.ID, ch)
	return ""
}

func ruleStopLocked(id string) {
	if engFr != nil {
		engFr.SetNamed(id, nil)
	}
	if ch := engRules[id]; ch != nil {
		ch.Close()
		delete(engRules, id)
	}
}

// engineRuleStop stops rule chain id ("" = all).
func engineRuleStop(id string) {
	engMu.Lock()
	defer engMu.Unlock()
	if id != "" {
		ruleStopLocked(id)
		return
	}
	for id := range engRules {
		ruleStopLocked(id)
	}
}

//export Java_dev_resproxy_net_ChainEngine_nativeRuleChain
func Java_dev_resproxy_net_ChainEngine_nativeRuleChain(env *C.JNIEnv, cls C.jclass, args C.jstring) C.jstring {
	return jStr(env, engineRuleChain(goStr(env, args)))
}

//export Java_dev_resproxy_net_ChainEngine_nativeRuleStop
func Java_dev_resproxy_net_ChainEngine_nativeRuleStop(env *C.JNIEnv, cls C.jclass, id C.jstring) {
	engineRuleStop(goStr(env, id))
}

// engineStatus: {running, kinds, handshakeAt (unix s, 0 = none), rttMs, lastError, lastCode, lastErrorAt (unix ms)}.
func engineStatus() string {
	engMu.Lock()
	defer engMu.Unlock()
	out := map[string]any{"running": engCh != nil, "kinds": []string{}, "handshakeAt": 0, "rttMs": 0}
	if engCh != nil {
		out["kinds"] = engCh.Kinds()
		if wg := engCh.WG(); wg != nil {
			if hs := wg.Handshake(); !hs.IsZero() {
				out["handshakeAt"] = hs.Unix()
			}
		}
	}
	if engRttN > 0 {
		out["rttMs"] = engRtt.Milliseconds()
	}
	if engFr != nil {
		msg, code, at := engFr.LastError()
		out["lastError"], out["lastCode"] = msg, code
		if !at.IsZero() {
			out["lastErrorAt"] = at.UnixMilli()
		}
	}
	return jsonStr(out)
}

func enginePing(target string) int {
	engMu.Lock()
	ch := engCh
	engMu.Unlock()
	if ch == nil || ch.WG() == nil {
		return -1
	}
	ms, err := ch.WG().Ping(target)
	if err != nil {
		return -1
	}
	return ms
}

//export Java_dev_resproxy_net_ChainEngine_nativeStart
func Java_dev_resproxy_net_ChainEngine_nativeStart(env *C.JNIEnv, cls C.jclass, args C.jstring) C.jstring {
	return jStr(env, engineStart(goStr(env, args)))
}

//export Java_dev_resproxy_net_ChainEngine_nativeStop
func Java_dev_resproxy_net_ChainEngine_nativeStop(env *C.JNIEnv, cls C.jclass) {
	engineStop()
}

//export Java_dev_resproxy_net_ChainEngine_nativeStatus
func Java_dev_resproxy_net_ChainEngine_nativeStatus(env *C.JNIEnv, cls C.jclass) C.jstring {
	return jStr(env, engineStatus())
}

//export Java_dev_resproxy_net_ChainEngine_nativePing
func Java_dev_resproxy_net_ChainEngine_nativePing(env *C.JNIEnv, cls C.jclass, target C.jstring) C.jint {
	return C.jint(enginePing(goStr(env, target)))
}
