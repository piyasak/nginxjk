import { describe, expect, it } from 'vitest'
import { mount } from '@vue/test-utils'
import StatusBadge from '../../src/components/StatusBadge.vue'
import DiffList from '../../src/components/DiffList.vue'
import ErrorBanner from '../../src/components/ErrorBanner.vue'
import SimBadge from '../../src/components/SimBadge.vue'

describe('StatusBadge', () => {
  it('labels missing state as unknown with an explanation, not healthy', () => {
    const w = mount(StatusBadge, { props: { state: null } })
    expect(w.text()).toBe('unknown')
    expect(w.classes()).toContain('unknown')
    expect(w.attributes('title')).toContain('not healthy')
  })
  it('renders known states with their class', () => {
    const w = mount(StatusBadge, { props: { state: 'in_sync' } })
    expect(w.text()).toBe('in sync')
    expect(w.classes()).toContain('ok')
  })
})

describe('DiffList', () => {
  it('renders field-level changes as text', () => {
    const w = mount(DiffList, {
      props: { diff: [{ kind: 'route', label: 'app.example.com/', change: 'modified', fields: [{ field: 'pool', before: 'a', after: 'b' }] }, { kind: 'pool', label: 'web', change: 'added' }] },
    })
    expect(w.text()).toContain('modified route app.example.com/')
    expect(w.text()).toContain('pool: a → b')
    expect(w.find('.diff-add').text()).toContain('added pool web')
  })
  it('escapes untrusted labels instead of rendering HTML', () => {
    const w = mount(DiffList, { props: { diff: [{ kind: 'route', label: '<img src=x onerror=alert(1)>', change: 'added' }] } })
    expect(w.find('img').exists()).toBe(false)
    expect(w.text()).toContain('<img src=x onerror=alert(1)>')
  })
  it('says when there are no changes', () => {
    expect(mount(DiffList, { props: { diff: [] } }).text()).toContain('No changes')
  })
})

describe('ErrorBanner', () => {
  it('is hidden without an error and announced with one', () => {
    expect(mount(ErrorBanner, { props: { error: null } }).find('[role=alert]').exists()).toBe(false)
    expect(mount(ErrorBanner, { props: { error: 'boom' } }).find('[role=alert]').text()).toBe('boom')
  })
})

describe('SimBadge', () => {
  it('labels simulated data and stays hidden for live data', () => {
    expect(mount(SimBadge, { props: { simulated: true } }).text()).toBe('simulated')
    expect(mount(SimBadge, { props: { simulated: false } }).text()).toBe('')
  })
})

describe('views', () => {
  it('pass the simulated flag to every SimBadge (a bare v-if never renders)', async () => {
    const files = import.meta.glob('../../src/views/*.vue', { query: '?raw', import: 'default', eager: true }) as Record<string, string>
    for (const [name, src] of Object.entries(files)) {
      for (const tag of src.match(/<SimBadge[^>]*>/g) ?? []) expect(tag, name).toContain(':simulated=')
    }
  })
})
