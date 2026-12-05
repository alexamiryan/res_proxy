package chain

import "errors"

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
