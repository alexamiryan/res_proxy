// core/health.ts: request outcomes counted once and failure streaks independent of tick timing (stability review
// S2, S9).
import { describe, expect, it } from 'vitest'
import { FailureStreak, RequestQueue, helperDelta } from '../src/core/health'

/** Runs the health loop's step for direct mode at [now]: drain, add to the streak. */
function tick(q: RequestQueue, s: FailureStreak, now: number) {
  s.add(q.drain())
  return s.failing(now)
}

describe('direct-mode failure streak', () => {
  it('two failures at 4.5 s are counted once by ticks at 5 s and 10 s', () => {
    const q = new RequestQueue(), s = new FailureStreak()
    q.note(false, 'a.test', 4500); q.note(false, 'b.test', 4500)
    tick(q, s, 5000)
    tick(q, s, 10_000)
    expect(s.fails).toBe(2)
    expect(s.hosts).toBe(2)
    expect(s.since).toBe(4500)
  })

  it('a delayed tick still sees three failures across two hosts, from the first failure on', () => {
    const q = new RequestQueue(), s = new FailureStreak()
    q.note(false, 'a.test', 1000); q.note(false, 'b.test', 2000); q.note(false, 'a.test', 3000)
    // The alarm comes 30 s late: nothing is lost, and 20 s are measured from the first failure.
    expect(tick(q, s, 30_000)).toBe(true)
    expect(s.fails).toBe(3)
    expect(s.hosts).toBe(2)
  })

  it('the same events give the same result whatever the tick alignment', () => {
    const events: [boolean, string, number][] = [[false, 'a', 1000], [false, 'b', 7000], [false, 'a', 12_000]]
    for (const ticks of [[5000, 10_000, 15_000, 25_000], [13_000, 25_000], [25_000], [2000, 8000, 25_000]]) {
      const q = new RequestQueue(), s = new FailureStreak()
      let i = 0, result = false
      for (const t of ticks) {
        while (i < events.length && events[i][2] <= t) { q.note(events[i][0], events[i][1], events[i][2]); i++ }
        result = tick(q, s, t)
      }
      expect([s.fails, s.hosts, s.since, result]).toEqual([3, 2, 1000, true])
    }
  })

  it('one failed host alone is not tabs without internet', () => {
    const q = new RequestQueue(), s = new FailureStreak()
    for (let t = 0; t < 10; t++) q.note(false, 'a.test', t * 1000)
    expect(tick(q, s, 30_000)).toBe(false)
  })

  it('a success ends the streak, in either order within one tick', () => {
    const q = new RequestQueue(), s = new FailureStreak()
    q.note(false, 'a', 1000); q.note(false, 'b', 2000); q.note(true, 'c', 3000)
    tick(q, s, 5000)
    expect(s.fails).toBe(0)
    q.note(true, 'c', 6000); q.note(false, 'a', 7000)
    tick(q, s, 10_000)
    expect([s.fails, s.since]).toEqual([1, 7000])
  })

  it('the queue is bounded', () => {
    const q = new RequestQueue(10)
    for (let i = 0; i < 50; i++) q.note(false, 'a', i)
    expect(q.drain().map((e) => e.at)).toEqual([40, 41, 42, 43, 44, 45, 46, 47, 48, 49])
    expect(q.drain()).toEqual([])
  })
})

describe('helper counters', () => {
  it('a dial without an answer is not a success', () => {
    const seen = { conns: 5, connFails: 0, answered: 5, unanswered: 0 }
    expect(helperDelta({ conns: 9, connFails: 0, answered: 5, unanswered: 2 }, seen)).toEqual({ ok: 0, fail: 2 })
    expect(helperDelta({ conns: 9, connFails: 1, answered: 6, unanswered: 2 }, seen)).toEqual({ ok: 1, fail: 3 })
  })

  it('older helpers without `answered` fall back to dial outcomes', () => {
    expect(helperDelta({ conns: 4, connFails: 2 }, { conns: 1, connFails: 1 })).toEqual({ ok: 3, fail: 1 })
  })

  it('counters that start over (helper restarted) never go negative', () => {
    expect(helperDelta({ conns: 0, connFails: 0, answered: 0, unanswered: 0 }, { conns: 9, connFails: 9, answered: 9, unanswered: 9 })).toEqual({ ok: 0, fail: 0 })
  })

  it('streak from counts: answers reset it, failures start it at the poll', () => {
    const s = new FailureStreak()
    s.addCounts(1000, 0, 2); s.addCounts(6000, 0, 1)
    expect([s.fails, s.since]).toEqual([3, 1000])
    expect(s.failing(22_000, 2)).toBe(true)
    s.addCounts(23_000, 1, 0)
    expect(s.fails).toBe(0)
  })
})
