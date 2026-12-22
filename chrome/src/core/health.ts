// Health-loop bookkeeping for tabs' real requests, independent of when the loop happens to tick (stability review
// S9): every request outcome is consumed exactly once, and the failure streak and its distinct hosts come from the
// same events. No chrome.* here, so it is unit-tested.

export interface RequestEvent { at: number; ok: boolean; host: string }

/** Direct mode: request outcomes reported by webRequest, waiting for the next health tick. Bounded. */
export class RequestQueue {
  private events: RequestEvent[] = []
  constructor(private readonly max = 500) {}

  note(ok: boolean, host: string, at = Date.now()) {
    this.events.push({ at, ok, host })
    if (this.events.length > this.max) this.events.splice(0, this.events.length - this.max)
  }

  /** Everything noted since the last drain, oldest first; each event is returned once. */
  drain(): RequestEvent[] {
    const e = this.events
    this.events = []
    return e
  }

  clear() { this.events = [] }
}

/** Hosts kept per streak (only the count matters beyond 2). */
const MAX_HOSTS = 32

/**
 * The current run of failures with no success in between: when it began (the first failure's own time, not the
 * tick that saw it), how many failures and which hosts. A success ends it.
 */
export class FailureStreak {
  since = 0
  fails = 0
  private hostSet = new Set<string>()

  get hosts(): number { return this.hostSet.size }

  reset() { this.since = 0; this.fails = 0; this.hostSet.clear() }

  /** Applies events in time order. */
  add(events: RequestEvent[]) {
    for (const e of [...events].sort((a, b) => a.at - b.at)) {
      if (e.ok) { this.reset(); continue }
      if (!this.since) this.since = e.at
      this.fails++
      if (e.host && this.hostSet.size < MAX_HOSTS) this.hostSet.add(e.host)
    }
  }

  /** Counted outcomes without event times (helper counters): successes end the streak, failures start one at [now]. */
  addCounts(now: number, ok: number, fail: number) {
    if (ok > 0) { this.reset(); return }
    if (fail > 0) { if (!this.since) this.since = now; this.fails += fail }
  }

  /** Tabs have no internet: only failures (≥ 3, across ≥ 2 hosts) for more than 20 s. */
  failing(now: number, hosts = this.hosts): boolean {
    return !!this.since && now - this.since > 20_000 && this.fails >= 3 && hosts >= 2
  }
}

/**
 * Helper status counters → new outcomes since the last poll. A response (first byte back) is a success; a dial
 * alone isn't (stability review S2). Older helpers without `answered` fall back to dial outcomes.
 */
export interface HelperCounters { conns: number; connFails: number; answered?: number; unanswered?: number }

export function helperDelta(st: HelperCounters, seen: HelperCounters): { ok: number; fail: number } {
  const d = (a: number | undefined, b: number | undefined) => Math.max(0, (a ?? 0) - (b ?? 0))
  if (st.answered === undefined) return { ok: d(st.conns, seen.conns), fail: d(st.connFails, seen.connFails) }
  return { ok: d(st.answered, seen.answered), fail: d(st.connFails, seen.connFails) + d(st.unanswered, seen.unanswered) }
}
