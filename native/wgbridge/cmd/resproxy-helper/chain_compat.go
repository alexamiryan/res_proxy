package main

import "resproxy/wgbridge/internal/chain"

// The upstream and WireGuard code lives in internal/chain (shared with the Android library); short names here.
type (
	endpoint     = chain.Endpoint
	refusedError = chain.RefusedError
	dialFunc     = chain.DialFunc
	wgTunnel     = chain.WG
)

var (
	dialUpstream  = chain.DialUpstream
	probeUpstream = chain.Probe
	withCode      = chain.WithCode
	errorCode     = chain.ErrorCode
	errAuth       = chain.ErrAuth
	validHost     = chain.ValidTargetHost
)
