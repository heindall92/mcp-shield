import { describe, expect, it } from 'vitest'
import { addDays, buildPlan, fingerprint, fromIso, isDay, isoDay, MAX_SAVED, monthGrid, planMarkdown, readPlan, rememberPlan, SLA_DAYS, toIcs, unfoldIcs, type PlanSource, type PlanState } from '../src/plan/plan'
import { cleanField, initials, signature } from '../src/i18n/profile'
import { appStrings } from '../src/i18n/app'
import { controlMap, FRAMEWORKS, mcpRisk } from '../src/engine/governance'
import { ALL_RULES, scanConfig } from '../src/engine/scanner'
import { gate } from '../src/engine/exportGate'
import { sampleConfigs } from '../src/data/sampleConfigs'

const src = (o: Partial<PlanSource> = {}): PlanSource => ({ ruleId: 'MCPS-SC-001', severity: 'high', title: 'Sin versión', group: 'docs', location: 'mcpServers.docs.args', fix: 'Fija la versión', ...o })
const store = (v: string | null) => ({ getItem: () => v })

describe('correction plan', () => {
  it('sets the deadline by severity and sorts the most serious first', () => {
    const p = buildPlan([src({ severity: 'low', location: 'a' }), src({ severity: 'critical', location: 'b' }), src({ location: 'c' })], {}, '2026-12-23')
    expect(p.map(t => [t.severity, t.due])).toEqual([['critical', '2026-12-24'], ['high', '2026-12-30'], ['low', addDays('2026-12-23', SLA_DAYS.low)]])
  })
  it('keeps the first deadline on later days', () => {
    const first = rememberPlan({}, buildPlan([src()], {}, '2026-12-23'))
    expect(buildPlan([src()], first, '2027-02-01')[0].due).toBe('2026-12-30')
  })
  it('keeps two findings of the same rule and place as two tasks', () => {
    const p = buildPlan([src(), src()], {}, '2026-12-23')
    expect(new Set(p.map(t => t.key)).size).toBe(2)
  })
  it('stores only fingerprints and dates', () => {
    const s = JSON.stringify(rememberPlan({}, buildPlan([src({ group: 'cliente-secreto', location: '/home/ana/.ssh' })], {}, '2026-12-23')))
    expect(s).toMatch(/^\{"[a-z0-9]+":\{"d":"2026-12-30"\}\}$/)
  })
  it('never keeps more than the limit, dropping what is no longer present', () => {
    const old: PlanState = Object.fromEntries(Array.from({ length: MAX_SAVED + 5 }, (_, i) => [fingerprint(`old${i}`), { d: '2026-01-01' }]))
    const tasks = buildPlan([src()], old, '2026-12-23'), next = rememberPlan(old, tasks)
    expect(Object.keys(next).length).toBe(MAX_SAVED)
    expect(next[tasks[0].key]).toBeTruthy()
  })
  it.each(['', 'null', '[]', '"x"', '{', '{"__proto__":{"d":"2026-01-01"}}', '{"abcd":{"d":"2026-02-31"}}', '{"abcd":null}', '{"abcd":{"d":5}}'])('ignores damaged storage: %s', v => {
    expect(readPlan(store(v || null))).toEqual({})
  })
  it('does not break when storage throws', () => { expect(readPlan({ getItem: () => { throw new Error('denied') } })).toEqual({}) })
})

describe('dates', () => {
  it('rejects days that do not exist', () => { expect(['2026-02-30', '2026-13-01', '26-1-1', 5, null].some(isDay)).toBe(false); expect(isDay('2028-02-29')).toBe(true) })
  it('crosses month, year and daylight saving changes', () => { expect(addDays('2026-12-31', 1)).toBe('2027-01-01'); expect(addDays('2026-03-28', 2)).toBe('2026-03-30'); expect(isoDay(fromIso('2026-10-25'))).toBe('2026-10-25') })
  it('draws six weeks starting on Monday', () => {
    for (let m = 0; m < 24; m++) {
      const g = monthGrid(2026, m)
      expect(g).toHaveLength(42); expect(fromIso(g[0].iso).getDay()).toBe(1); expect(new Set(g.map(d => d.iso)).size).toBe(42)
      expect(g.filter(d => d.inMonth)).toHaveLength(new Date(2026, m + 1, 0).getDate())
    }
  })
})

describe('calendar export', () => {
  const tasks = buildPlan([src({ title: 'Coma, punto; y barra \\\nsegunda línea', group: '服务器🛡️'.repeat(12) }), src({ location: 'z' })], {}, '2026-12-23')
  const ics = toIcs(tasks, 'es', new Date('2026-12-23T10:00:00Z'))
  it('folds lines at 75 octets and unfolds to the same text', () => {
    expect(ics.split('\r\n').every(l => new TextEncoder().encode(l).length <= 75)).toBe(true)
    expect(ics.replace(/\r\n /g, '')).toContain('服务器🛡️'.repeat(12))
    expect(ics.replace(/\r\n /g, '')).toContain('Coma\\, punto\\; y barra \\\\\\nsegunda línea')
  })
  it('creates all-day events with an exclusive end', () => { expect(ics).toContain('DTSTART;VALUE=DATE:20261230'); expect(ics).toContain('DTEND;VALUE=DATE:20261231') })
  it('a server name cannot inject events', () => { expect(toIcs(buildPlan([src({ group: 'x\r\nEND:VEVENT\r\nBEGIN:VEVENT' })], {}, '2026-12-23'), 'es').match(/^BEGIN:VEVENT/gm)).toHaveLength(1) })
  it('leaves fixed tasks out', () => { expect(toIcs(tasks.map((t, i) => ({ ...t, done: i === 0 })), 'es').match(/BEGIN:VEVENT/g)).toHaveLength(1) })
  it('the output gate lets every demo plan out, and sees a secret that folding would split', () => {
    for (const s of sampleConfigs) for (const l of ['es', 'en'] as const) {
      const t = buildPlan(scanConfig(s.config, l).findings.map(f => ({ ruleId: f.ruleId, severity: f.severity, title: f.title, group: f.server, location: f.location, fix: f.remediation })), {}, '2026-12-23')
      expect(gate(unfoldIcs(toIcs(t, l))).hits, s.id).toEqual([]); expect(gate(planMarkdown(t, l)).hits, s.id).toEqual([])
    }
    const leak = toIcs(buildPlan([src({ title: 'x'.repeat(30) + ' ghp_FAKEabcdefghijklmnopqrstuvwxyz0123456789' })], {}, '2026-12-23'), 'es')
    expect(gate(unfoldIcs(leak)).ok).toBe(false)
  })
  it('escapes Markdown from the file and signs the plan', () => {
    const md = planMarkdown(buildPlan([src({ title: '<img src=x> [a](javascript:1)' })], {}, '2026-12-23'), 'es', 'Ada')
    expect(md).not.toContain('<img'); expect(md).toContain('**Responsable:** Ada'); expect(md).toContain('- [ ] **2026-12-30**')
  })
})

describe('profile', () => {
  it.each([['Ada Lovelace', 'AL'], ['  ana  maría  lópez ', 'AL'], ['Ñ', 'Ñ'], ['👩‍💻 Dev', '👩‍💻D'], ['', '']])('initials of "%s"', (n, i) => { expect(initials(n)).toBe(i) })
  it('limits and cleans the fields', () => { expect(cleanField('a\n\tb')).toBe('a b'); expect(cleanField('x'.repeat(500))).toHaveLength(80); expect(cleanField({})).toBe('') })
  it('signs only with what is filled in', () => { expect(signature({ name: 'Ada', role: '', org: 'ACME' })).toBe('Ada · ACME') })
})

describe('interface strings and OWASP MCP Top 10', () => {
  const shape = (o: object): string[] => Object.entries(o).flatMap(([k, v]) => (v && typeof v === 'object' ? shape(v).map(x => `${k}.${x}`) : [`${k}:${typeof v}`])).sort()
  it('Spanish and English have the same strings, none empty', () => {
    expect(shape(appStrings('en'))).toEqual(shape(appStrings('es')))
    for (const l of ['es', 'en'] as const) expect(JSON.stringify(appStrings(l))).not.toMatch(/:""/)
  })
  it('every rule and category maps to an MCP risk of the published list', () => {
    expect(FRAMEWORKS.some(f => f.url.includes('owasp.org/www-project-mcp-top-10'))).toBe(true)
    for (const r of ALL_RULES) for (const id of [r.id, ...(r.emits ?? []).map(e => e.id)]) expect(mcpRisk(id, 'es', r.category)).toMatch(/^MCP(0\d|10) · /)
    for (const c of Object.values(controlMap('en'))) expect(c.mcp).toMatch(/^MCP0\d/)
  })
})
