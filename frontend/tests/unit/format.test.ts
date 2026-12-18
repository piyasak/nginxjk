import { describe, expect, it } from 'vitest'
import { ago, pct, stateClass } from '../../src/format'

describe('stateClass', () => {
  it('never renders unknown or stale state as healthy', () => {
    for (const s of [undefined, null, '', 'unknown', 'never_seen', 'whatever']) expect(stateClass(s)).toBe('unknown')
    expect(stateClass('stale')).toBe('bad')
    expect(stateClass('drift')).toBe('bad')
  })
  it('maps healthy states to ok', () => {
    expect(stateClass('healthy')).toBe('ok')
    expect(stateClass('in_sync')).toBe('ok')
  })
  it('maps pending approval to warn', () => expect(stateClass('pending_approval')).toBe('warn'))
})

describe('formatting', () => {
  it('formats relative time', () => {
    expect(ago(null)).toBe('never')
    expect(ago(new Date(Date.now() - 5000).toISOString())).toBe('5s ago')
  })
  it('handles zero totals in percentages', () => {
    expect(pct(1, 0)).toBe('—')
    expect(pct(1, 4)).toBe('25.0%')
  })
})
