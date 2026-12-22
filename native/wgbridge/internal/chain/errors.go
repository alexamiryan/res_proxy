package chain

import (
	"errors"
	"net"
	"time"
)

// CodedError carries the reply "code" the apps act on (auth, vpn, …).
type CodedError struct {
	Code string
	Err  error
}

func (e *CodedError) Error() string { return e.Err.Error() }
func (e *CodedError) Unwrap() error { return e.Err }

// WithCode tags err with a reply code.
func WithCode(code string, err error) error { return &CodedError{code, err} }

// ErrorCode is the reply's "code": an explicit WithCode, or "refused" when the proxy answered but couldn't reach the
// target. For the probe that means a sticky session's exit node went offline; the extension / iOS then start a new one.
func ErrorCode(err error) string {
	var ce *CodedError
	if errors.As(err, &ce) {
		return ce.Code
	}
	var re *RefusedError
	if errors.As(err, &re) {
		return "refused"
	}
	return ""
}

// AcceptLoop hands ln's connections to serve until ln is closed. Any other error (out of file descriptors) passes:
// ending the loop left a socket that clients could still connect to and nobody answered, until the process ended.
func AcceptLoop(ln net.Listener, serve func(net.Conn)) {
	for {
		c, err := ln.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go serve(c)
	}
}
