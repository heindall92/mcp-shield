import { useSyncExternalStore } from 'react'

/** Optional identity printed on reports. Stays in this browser (mcps-profile) and "Reset" deletes it. */
export interface Profile { name: string; role: string; org: string }
export const EMPTY_PROFILE: Profile = { name: '', role: '', org: '' }
const KEY = 'mcps-profile', CHANGED = 'mcps:profile'
export const cleanField = (v: unknown) => (typeof v === 'string' ? v.replace(/\s+/g, ' ').slice(0, 80) : '')
let raw: string | null = null, cached = EMPTY_PROFILE
function snapshot(): Profile {
  let now: string | null = null
  try { now = localStorage.getItem(KEY) } catch { /* private mode */ }
  if (now === raw) return cached
  raw = now
  try { const j = JSON.parse(now ?? '{}') as Partial<Profile>; cached = { name: cleanField(j.name), role: cleanField(j.role), org: cleanField(j.org) } } catch { cached = EMPTY_PROFILE }
  return cached
}
const subscribe = (f: () => void) => { addEventListener(CHANGED, f); addEventListener('storage', f); return () => { removeEventListener(CHANGED, f); removeEventListener('storage', f) } }
export const profileChanged = () => { dispatchEvent(new Event(CHANGED)) }
export function saveProfile(p: Profile) {
  const v = { name: cleanField(p.name).trim(), role: cleanField(p.role).trim(), org: cleanField(p.org).trim() }
  try { if (v.name || v.role || v.org) localStorage.setItem(KEY, JSON.stringify(v)); else localStorage.removeItem(KEY) } catch { /* private mode */ }
  profileChanged()
}
export const useProfile = () => useSyncExternalStore(subscribe, snapshot, () => EMPTY_PROFILE)
/** First letters of the first and last word, by grapheme, so an emoji or an accent does not break. */
export function initials(name: string): string {
  const words = name.trim().split(/\s+/).filter(Boolean)
  const first = (w: string) => { const S = (Intl as unknown as { Segmenter?: new (l?: string, o?: object) => { segment(s: string): Iterable<{ segment: string }> } }).Segmenter; return S ? [...new S(undefined, { granularity: 'grapheme' }).segment(w)][0]?.segment ?? '' : [...w][0] ?? '' }
  return words.length ? (first(words[0]) + (words.length > 1 ? first(words[words.length - 1]) : '')).toUpperCase() : ''
}
export const signature = (p: Profile) => [p.name, p.role, p.org].filter(Boolean).join(' · ')
