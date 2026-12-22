package main

import (
	"sync"
	"sync/atomic"
	"time"
)

// Per-flow outcomes of the default chain's relay connections (stability review S2). A completed dial (`conns`) says
// nothing about whether the site answered: proxies accept CONNECTs to silent or dead targets. Each flow gets one
// outcome at most:
//   - answered: its first downstream payload byte arrived;
//   - unanswered: it sent upstream payload and got no byte back within unansweredAfter of its first upload, or it
//     closed that way.
//
// Flows that never send (preconnections) count in neither. Tailnet, rule and LAN-direct flows aren't tracked: they
// say nothing about the default chain. The counters start at zero with each start of the
// upstream (like conns / connFails), and consumers take differences.

// unansweredAfter: how long a flow that sent data may wait for its first reply byte (tests shorten it).
var unansweredAfter = 20 * time.Second

type flow struct {
	s     *state
	host  string
	drops int64        // s.drops when the flow started: connections we drop ourselves get no outcome
	phase atomic.Int32 // flowIdle → flowWaiting (sent) → flowDone (outcome counted); flowIdle → flowDone (answered)
	mu    sync.Mutex
	timer *time.Timer
}

const (
	flowIdle int32 = iota
	flowWaiting
	flowDone
)

func (s *state) newFlow(host string) *flow { return &flow{s: s, host: host, drops: s.drops.Load()} }

// sent: the client's payload reached the upstream. Arms the reply timer on the first upload only.
func (f *flow) sent() {
	if f == nil || !f.phase.CompareAndSwap(flowIdle, flowWaiting) {
		return
	}
	f.mu.Lock()
	if f.phase.Load() == flowWaiting {
		f.timer = time.AfterFunc(unansweredAfter, f.expire)
	}
	f.mu.Unlock()
}

// got: payload from the target reached the client.
func (f *flow) got() {
	if f == nil {
		return
	}
	for {
		p := f.phase.Load()
		if p == flowDone {
			return
		}
		if f.phase.CompareAndSwap(p, flowDone) {
			f.s.answered.Add(1)
			f.stopTimer()
			return
		}
	}
}

func (f *flow) expire() {
	if f.phase.CompareAndSwap(flowWaiting, flowDone) && f.s.drops.Load() == f.drops {
		f.s.recordUnanswered(f.host)
	}
}

// closed: the flow ended. One that sent and never got a reply is unanswered (if its timer hasn't counted it yet).
func (f *flow) closed() {
	if f == nil {
		return
	}
	f.expire()
	f.stopTimer()
}

func (f *flow) stopTimer() {
	f.mu.Lock()
	if f.timer != nil {
		f.timer.Stop()
	}
	f.mu.Unlock()
}

func (s *state) recordUnanswered(host string) {
	s.unanswered.Add(1)
	s.lastErr.Store("a connection got no reply")
	s.recordFailedHost(host)
}

func (s *state) recordFailedHost(host string) {
	s.failMu.Lock()
	s.fails = append(s.fails, hostFail{time.Now(), host})
	if len(s.fails) > 500 {
		s.fails = s.fails[250:]
	}
	s.failMu.Unlock()
}

// flowWriter counts bytes like countWriter and tells the flow when payload went through.
type flowWriter struct {
	w    countWriter
	hook func()
}

func (f *flowWriter) Write(p []byte) (int, error) {
	n, err := f.w.Write(p)
	if n > 0 && f.hook != nil {
		f.hook()
	}
	return n, err
}
