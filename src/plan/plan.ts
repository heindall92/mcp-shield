/** Correction plan: findings turned into dated tasks. Pure functions, no React. */
import type { Severity } from '../types/mcp.types'
import type { Lang } from '../i18n/lang'
import { pick } from '../i18n/lang'
import { mdEscape } from '../engine/sarifExporter'

export interface PlanSource { ruleId: string; severity: Severity; title: string; group: string; location: string; fix: string }
export interface PlanTask extends PlanSource { key: string; due: string; done: boolean }
/** What survives a reload: a hash and a date per task. Never names, titles or anything from the file. */
export type PlanState = Record<string, { d: string; x?: 1 }>

/** Days to fix each severity, counted from the day the finding is first seen. */
export const SLA_DAYS: Record<Severity, number> = { critical: 1, high: 7, medium: 30, low: 90 }
const RANK: Record<Severity, number> = { critical: 0, high: 1, medium: 2, low: 3 }
export const MAX_SAVED = 1000

/** Calendar days in local time as YYYY-MM-DD, without the UTC shift of toISOString(). */
export const isoDay = (d: Date) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`
export const fromIso = (s: string) => { const [y, m, d] = s.split('-').map(Number); return new Date(y, m - 1, d) }
export const addDays = (s: string, n: number) => { const d = fromIso(s); d.setDate(d.getDate() + n); return isoDay(d) }
export const isDay = (s: unknown): s is string => typeof s === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(s) && isoDay(fromIso(s)) === s

/** cyrb53: a short stable fingerprint, so the stored plan does not reveal what the file contained. */
export function fingerprint(text: string): string {
  let a = 0xdeadbeef, b = 0x41c6ce57
  for (let i = 0; i < text.length; i++) { const c = text.charCodeAt(i); a = Math.imul(a ^ c, 2654435761); b = Math.imul(b ^ c, 1597334677) }
  a = Math.imul(a ^ (a >>> 16), 2246822507) ^ Math.imul(b ^ (b >>> 13), 3266489909)
  b = Math.imul(b ^ (b >>> 16), 2246822507) ^ Math.imul(a ^ (a >>> 13), 3266489909)
  return (4294967296 * (2097151 & b) + (a >>> 0)).toString(36)
}
export const taskKey = (s: PlanSource) => fingerprint([s.ruleId, s.group, s.location].join('\u0000'))

export function buildPlan(sources: PlanSource[], state: PlanState, today: string): PlanTask[] {
  const seen = new Map<string, number>()
  return sources.map(s => {
    // Several findings of the same rule in the same place keep separate tasks
    const base = taskKey(s), n = seen.get(base) ?? 0
    seen.set(base, n + 1)
    const key = n ? `${base}-${n}` : base
    const saved = Object.prototype.hasOwnProperty.call(state, key) ? state[key] : undefined
    return { ...s, key, due: saved?.d ?? addDays(today, SLA_DAYS[s.severity]), done: saved?.x === 1 }
  }).sort((a, b) => RANK[a.severity] - RANK[b.severity] || a.due.localeCompare(b.due))
}

/** State to store after showing a plan: new tasks get their date fixed, so it does not move every day. */
export function rememberPlan(state: PlanState, tasks: PlanTask[]): PlanState {
  const next: PlanState = { ...state }
  for (const t of tasks) next[t.key] = { d: t.due, ...(t.done ? { x: 1 } : {}) }
  const keys = Object.keys(next)
  if (keys.length > MAX_SAVED) { const current = new Set(tasks.map(t => t.key)); for (const k of keys) { if (Object.keys(next).length <= MAX_SAVED) break; if (!current.has(k)) delete next[k] } }
  return next
}

export const PLAN_KEY = 'mcps-plan'
export function readPlan(store: Pick<Storage, 'getItem'> | undefined = typeof localStorage === 'undefined' ? undefined : localStorage): PlanState {
  try {
    const j: unknown = JSON.parse(store?.getItem(PLAN_KEY) ?? '{}')
    if (!j || typeof j !== 'object' || Array.isArray(j)) return {}
    const out: PlanState = {}
    for (const [k, v] of Object.entries(j as Record<string, { d?: unknown; x?: unknown }>)) if (/^[a-z0-9-]{4,20}$/.test(k) && v && isDay(v.d)) out[k] = { d: v.d, ...(v.x === 1 ? { x: 1 } : {}) }
    return out
  } catch { return {} }
}
export function writePlan(state: PlanState, store: Pick<Storage, 'setItem'> | undefined = typeof localStorage === 'undefined' ? undefined : localStorage) {
  try { store?.setItem(PLAN_KEY, JSON.stringify(state)) } catch { /* private mode or full */ }
}

export interface MonthDay { iso: string; day: number; inMonth: boolean }
/** Six weeks starting on Monday, so the calendar never changes height. */
export function monthGrid(year: number, month: number): MonthDay[] {
  const first = new Date(year, month, 1)
  const start = new Date(year, month, 1 - ((first.getDay() + 6) % 7))
  return Array.from({ length: 42 }, (_, i) => { const d = new Date(start.getFullYear(), start.getMonth(), start.getDate() + i); return { iso: isoDay(d), day: d.getDate(), inMonth: d.getMonth() === first.getMonth() } })
}

const icsText = (s: string) => s.replace(/\\/g, '\\\\').replace(/\r?\n/g, '\\n').replace(/[,;]/g, c => '\\' + c)
/** RFC 5545: lines of at most 75 octets, continued with a space, never cutting a UTF-8 character. */
function fold(line: string): string {
  const enc = new TextEncoder()
  let out = '', size = 0
  for (const ch of line) { const n = enc.encode(ch).length; if (size + n > 75) { out += '\r\n '; size = 1 } out += ch; size += n }
  return out
}
export const unfoldIcs = (s: string) => s.replace(/\r\n /g, '')
/** All-day events for the open tasks, for any calendar application. */
export function toIcs(tasks: PlanTask[], lang: Lang, now = new Date()): string {
  const stamp = now.toISOString().replace(/[-:]/g, '').replace(/\.\d+/, '')
  const compact = (s: string) => s.replace(/-/g, '')
  const lines = ['BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//MCP-Shield//Plan//ES', 'CALSCALE:GREGORIAN', 'METHOD:PUBLISH',
    ...tasks.filter(t => !t.done).flatMap(t => ['BEGIN:VEVENT', `UID:${t.key}@mcp-shield`, `DTSTAMP:${stamp}`, `DTSTART;VALUE=DATE:${compact(t.due)}`, `DTEND;VALUE=DATE:${compact(addDays(t.due, 1))}`,
      `SUMMARY:${icsText(`[${t.ruleId}] ${t.group}: ${t.title}`)}`, `DESCRIPTION:${icsText(`${pick(lang, 'Cómo corregirlo', 'How to fix it')}: ${t.fix}`)}`, 'TRANSP:TRANSPARENT', 'END:VEVENT']),
    'END:VCALENDAR']
  return lines.map(fold).join('\r\n') + '\r\n'
}

export function planMarkdown(tasks: PlanTask[], lang: Lang, author = ''): string {
  const L = (es: string, en: string) => pick(lang, es, en)
  const groups = [...new Set(tasks.map(t => t.group))]
  return [`# ${L('Plan de corrección MCP-Shield', 'MCP-Shield correction plan')}`, '',
    ...(author ? [`- **${L('Responsable', 'Owner')}:** ${mdEscape(author)}`] : []),
    `- **${L('Tareas', 'Tasks')}:** ${tasks.filter(t => t.done).length}/${tasks.length} ${L('corregidas', 'fixed')}`, '',
    ...groups.flatMap(g => [`## ${mdEscape(g)}`, '', ...tasks.filter(t => t.group === g).flatMap(t => [`- [${t.done ? 'x' : ' '}] **${t.due}** · ${t.severity.toUpperCase()} · ${t.ruleId} · ${mdEscape(t.title)}`, `  - ${mdEscape(t.fix)}`]), ''])].join('\n')
}
