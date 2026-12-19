// UX-01 (M1): browsers compile an input's pattern with the `v` flag. An invalid one is
// ignored with only a console error, so client-side validation silently disappears.
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'

const root = join(import.meta.dirname, '../../src')
const vueFiles = (dir: string): string[] =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? vueFiles(join(dir, e.name)) : e.name.endsWith('.vue') ? [join(dir, e.name)] : []))

const patterns = vueFiles(root).flatMap((f) => [...readFileSync(f, 'utf8').matchAll(/\spattern="([^"]+)"/g)].map((m) => ({ file: f, pattern: m[1]! })))

describe('input pattern attributes', () => {
  it('there is at least one to check', () => expect(patterns.length).toBeGreaterThan(0))
  it.each(patterns)('$pattern compiles with the v flag ($file)', ({ pattern }) => {
    expect(() => new RegExp(`^(?:${pattern})$`, 'v')).not.toThrow()
  })
  it('the bootstrap username pattern matches what the server accepts', () => {
    const p = patterns.find((x) => x.file.endsWith('LoginView.vue'))!.pattern
    const re = new RegExp(`^(?:${p})$`, 'v')
    for (const ok of ['admin', 'a.b_c-d', 'x'.repeat(64)]) expect(re.test(ok)).toBe(true)
    for (const bad of ['ab', 'Admin', 'a b', 'x'.repeat(65), 'ad@min']) expect(re.test(bad)).toBe(false)
  })
})
