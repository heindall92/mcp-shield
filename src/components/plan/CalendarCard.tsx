/*
 * Adapted from Pin UI "Calendar Card" (MIT) · https://www.pinui.xyz
 * Kept: double-walled card, big day over the month, month progress, six fixed weeks. Changed: marks and filters the
 * plan's deadlines, Monday first, ES/EN, grid keyboard navigation, this app's tokens and no `motion` dependency.
 */
import { useMemo, useRef, useState, type KeyboardEvent } from 'react'
import { ChevronLeft, ChevronRight } from 'lucide-react'
import type { Severity } from '../../types/mcp.types'
import { addDays, fromIso, monthGrid, type PlanTask } from '../../plan/plan'
import { appStrings } from '../../i18n/app'
import type { Lang } from '../../i18n/lang'

const DOT: Record<Severity, string> = { critical: 'bg-red-400', high: 'bg-orange-400', medium: 'bg-amber-300', low: 'bg-slate-400' }
const ORDER: Severity[] = ['critical', 'high', 'medium', 'low']

export function CalendarCard({ tasks, today, day, onDay, lang }: { tasks: PlanTask[]; today: string; day: string | null; onDay: (d: string | null) => void; lang: Lang }) {
  const a = appStrings(lang)
  const [focus, setFocus] = useState(day ?? today)
  const grid = useRef<HTMLDivElement>(null)
  const view = fromIso(focus)
  const month = focus.slice(0, 7)
  const cells = useMemo(() => { const [y, m] = month.split('-').map(Number); return monthGrid(y, m - 1) }, [month])
  const byDay = useMemo(() => { const m = new Map<string, PlanTask[]>(); for (const t of tasks) if (!t.done) m.set(t.due, [...(m.get(t.due) ?? []), t]); return m }, [tasks])
  const long = new Intl.DateTimeFormat(lang, { weekday: 'long', day: 'numeric', month: 'long' })
  const week = Array.from({ length: 7 }, (_, i) => new Intl.DateTimeFormat(lang, { weekday: 'narrow' }).format(new Date(2024, 0, 1 + i)))
  const shift = (n: number) => { const d = new Date(view.getFullYear(), view.getMonth() + n, 1); setFocus(`${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-01`) }
  const key = (e: KeyboardEvent) => {
    const step = ({ ArrowLeft: -1, ArrowRight: 1, ArrowUp: -7, ArrowDown: 7 } as Record<string, number>)[e.key]
    if (e.key === 'PageUp' || e.key === 'PageDown') { e.preventDefault(); shift(e.key === 'PageUp' ? -1 : 1) } else if (step) { e.preventDefault(); setFocus(addDays(focus, step)) } else return
    requestAnimationFrame(() => grid.current?.querySelector<HTMLElement>('button[tabindex="0"]')?.focus())
  }
  const inMonth = tasks.filter(t => t.due.slice(0, 7) === month)
  const done = inMonth.filter(t => t.done).length
  const shown = fromIso(day ?? today)
  return (
    <section data-testid="calendar" aria-label={a.due} className="rounded-[30px] border border-white/[0.07] bg-white/[0.03] p-2">
      <div className="rounded-[23px] border border-white/[0.06] bg-surface px-4 pb-4 pt-5">
        <div className="flex items-start justify-between gap-2 px-1.5">
          <div><div className="text-[2.25rem] font-semibold leading-none tracking-[-0.03em] text-white tabular-nums">{shown.getDate()}</div>
            <div aria-live="polite" className="mt-1.5 text-[1.0625rem] text-slate-400 first-letter:uppercase">{new Intl.DateTimeFormat(lang, { month: 'long', year: 'numeric' }).format(view)}</div></div>
          <div className="flex gap-1">
            <button onClick={() => shift(-1)} aria-label={a.prevMonth} className="press focus-ring grid h-9 w-9 place-items-center rounded-full border border-white/[0.08] text-slate-300 hover:bg-white/[0.06]"><ChevronLeft size={16} aria-hidden /></button>
            <button onClick={() => shift(1)} aria-label={a.nextMonth} className="press focus-ring grid h-9 w-9 place-items-center rounded-full border border-white/[0.08] text-slate-300 hover:bg-white/[0.06]"><ChevronRight size={16} aria-hidden /></button>
          </div>
        </div>
        <div aria-hidden className="mx-1.5 mt-4 h-[5px] overflow-hidden rounded-full bg-white/[0.08]"><span className="block h-full origin-left rounded-full bg-accent transition-transform duration-300 ease-out" style={{ transform: `scaleX(${inMonth.length ? done / inMonth.length : 0})` }} /></div>
        <div aria-hidden className="mt-4 grid grid-cols-7 text-center text-[0.75rem] font-medium text-slate-400">{week.map((w, i) => <span key={i}>{w}</span>)}</div>
        <div ref={grid} onKeyDown={key} className="mt-1.5 grid grid-cols-7">
          {cells.map(c => { const list = byDay.get(c.iso) ?? [], on = day === c.iso, sevs = ORDER.filter(s => list.some(t => t.severity === s)); return (
            <button key={c.iso} tabIndex={c.iso === focus ? 0 : -1} aria-pressed={on} aria-current={c.iso === today ? 'date' : undefined} aria-label={a.dayTasks(long.format(fromIso(c.iso)), list.length)} onClick={() => { setFocus(c.iso); onDay(on ? null : c.iso) }}
              className={`focus-ring relative mx-auto grid h-10 w-10 place-items-center rounded-full text-[0.875rem] tabular-nums transition-colors duration-150 ${on ? 'bg-accent font-semibold text-accent-ink' : c.iso === today ? 'bg-white/[0.1] font-semibold text-white' : c.inMonth ? 'text-slate-200 hover:bg-white/[0.06]' : 'text-slate-400 hover:bg-white/[0.04]'}`}>
              <span className={sevs.length ? '-mt-1.5' : ''}>{c.day}</span>
              {sevs.length > 0 && <span aria-hidden className="absolute bottom-1.5 flex gap-[3px]">{sevs.slice(0, 3).map(s => <span key={s} className={`h-[5px] w-[5px] rounded-full ${on ? 'bg-current' : DOT[s]}`} />)}</span>}
            </button>) })}
        </div>
      </div>
    </section>
  )
}
