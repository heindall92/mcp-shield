import { useEffect, useId, useLayoutEffect, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { CircleHelp } from 'lucide-react'
import { usePrefs } from '../../i18n/prefs'
import { appStrings } from '../../i18n/app'

/** Contextual help. Opens on hover, focus or tap, stays inside the viewport and closes with Escape. */
export function Tip({ text, about }: { text: string; about: string }) {
  const { lang } = usePrefs()
  const [open, setOpen] = useState(false)
  const [pos, setPos] = useState<{ left: number; top: number; origin: string } | null>(null)
  const btn = useRef<HTMLButtonElement>(null), box = useRef<HTMLDivElement>(null), timer = useRef<number | undefined>(undefined)
  const id = useId()
  useLayoutEffect(() => {
    if (!open || !btn.current || !box.current) return
    const b = btn.current.getBoundingClientRect(), w = box.current.offsetWidth, h = box.current.offsetHeight
    const left = Math.max(12, Math.min(b.left + b.width / 2 - w / 2, document.documentElement.clientWidth - w - 12))
    const above = b.top - h - 8 > 72
    setPos({ left, top: above ? b.top - h - 8 : b.bottom + 8, origin: `${b.left + b.width / 2 - left}px ${above ? '100%' : '0'}` })
  }, [open])
  useEffect(() => {
    if (!open) return
    const key = (e: KeyboardEvent) => { if (e.key === 'Escape') { e.stopPropagation(); setOpen(false) } }
    const away = (e: Event) => { if (!btn.current?.contains(e.target as Node)) setOpen(false) }
    document.addEventListener('keydown', key, true); addEventListener('scroll', away, true); addEventListener('pointerdown', away)
    return () => { document.removeEventListener('keydown', key, true); removeEventListener('scroll', away, true); removeEventListener('pointerdown', away) }
  }, [open])
  useEffect(() => () => window.clearTimeout(timer.current), [])
  const later = (v: boolean, ms: number) => { window.clearTimeout(timer.current); timer.current = window.setTimeout(() => setOpen(v), ms) }
  return <>
    <button ref={btn} type="button" data-testid="tip" aria-label={`${appStrings(lang).tips.more}: ${about}`} aria-describedby={open ? id : undefined} aria-expanded={open}
      onClick={() => { window.clearTimeout(timer.current); setOpen(o => !o) }} onBlur={() => setOpen(false)}
      onPointerEnter={e => e.pointerType === 'mouse' && later(true, 180)} onPointerLeave={e => e.pointerType === 'mouse' && later(false, 80)}
      className="no-print tip-btn focus-ring relative inline-grid h-6 w-6 shrink-0 place-items-center rounded-full align-middle text-slate-400 hover:text-white"><CircleHelp size={14} aria-hidden /></button>
    {open && createPortal(<div ref={box} id={id} role="tooltip" className="tip-pop pointer-events-none fixed z-50 w-max max-w-[min(20rem,calc(100vw-1.5rem))] rounded-xl border border-white/[0.1] bg-elevated px-3 py-2 text-[0.78125rem] leading-relaxed text-slate-200 shadow-[0_16px_40px_-12px_rgb(var(--black)/0.6)]"
      style={{ left: pos?.left ?? 0, top: pos?.top ?? 0, transformOrigin: pos?.origin, visibility: pos ? 'visible' : 'hidden' }}>{text}</div>, document.body)}
  </>
}
