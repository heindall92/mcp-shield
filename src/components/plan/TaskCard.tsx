/*
 * Adapted from Pin UI "Task Card" (MIT) · https://www.pinui.xyz
 * Kept: subtasks hanging from one connector tree, ring that fills and draws its tick, progress pill.
 * Changed: real checkboxes, severity and deadline per subtask, this app's tokens and no `motion` dependency.
 */
import { useState } from 'react'
import { ChevronRight, CircleCheckBig, ServerCog, FileText } from 'lucide-react'
import type { PlanTask } from '../../plan/plan'
import { isDay } from '../../plan/plan'
import { usePrefs } from '../../i18n/prefs'
import { appStrings } from '../../i18n/app'

function Row({ task, today, last, onChange }: { task: PlanTask; today: string; last: boolean; onChange: (t: PlanTask) => void }) {
  const { t, lang } = usePrefs(), a = appStrings(lang)
  const [open, setOpen] = useState(false)
  const late = !task.done && task.due < today
  return (
    <li className="tk-row" data-last={last || undefined} data-done={task.done || undefined}>
      <label className="tk-check"><input type="checkbox" checked={task.done} onChange={e => onChange({ ...task, done: e.target.checked })} aria-label={a.markDone(task.title)} className="sr-only" />
        <svg viewBox="0 0 20 20" aria-hidden><circle cx="10" cy="10" r="8.9" /><path d="M6 10.4l2.7 2.7L14.2 7.4" /></svg></label>
      <div className="min-w-0 flex-1 pb-3">
        <button onClick={() => setOpen(o => !o)} aria-expanded={open} className="focus-ring flex w-full items-start gap-2 rounded-lg py-1.5 text-left">
          <span className="min-w-0 flex-1 text-[0.875rem] leading-snug text-slate-100 [overflow-wrap:anywhere]"><span className="tk-title">{task.title}</span></span>
          <ChevronRight size={15} aria-hidden className={`mt-0.5 shrink-0 text-slate-400 transition-transform duration-200 ${open ? 'rotate-90' : ''}`} />
        </button>
        <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1.5 text-[0.75rem]">
          <span className={`sev-${task.severity} rounded-md px-1.5 py-0.5 text-[0.6875rem] font-semibold`}>{t.sevNames[task.severity]}</span>
          <code className="text-slate-400">{task.ruleId}</code>
          <span className="flex items-center gap-1.5"><input type="date" value={task.due} aria-label={a.dueFor(task.title)} onChange={e => isDay(e.target.value) && onChange({ ...task, due: e.target.value })} className={`tk-date focus-ring rounded-md border border-white/[0.08] bg-white/[0.03] px-1.5 py-0.5 tabular-nums ${late ? 'text-red-300' : 'text-slate-300'}`} />
            {late && <span className="font-medium text-red-300">{a.late}</span>}{!task.done && task.due === today && <span className="font-medium text-amber-200">{a.today}</span>}</span>
        </div>
        {open && <p className="mt-2 text-[0.8125rem] leading-relaxed text-slate-300 [overflow-wrap:anywhere]"><b className="font-medium text-emerald-300">{t.fix}:</b> {task.fix}</p>}
      </div>
    </li>)
}

export function TaskCard({ group, file, tasks, all, today, onChange }: { group: string; file: boolean; tasks: PlanTask[]; all: PlanTask[]; today: string; onChange: (t: PlanTask) => void }) {
  const { lang } = usePrefs(), a = appStrings(lang)
  const done = all.filter(t => t.done).length, pct = done / all.length
  return (
    <article data-testid="task-card" className="card p-4 sm:p-5">
      <header className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <span aria-hidden className="grid h-9 w-9 shrink-0 place-items-center rounded-[10px] border border-white/[0.08] bg-white/[0.03] text-slate-300">{file ? <FileText size={17} strokeWidth={1.8} /> : <ServerCog size={17} strokeWidth={1.8} />}</span>
        <h2 className="min-w-0 flex-1 truncate text-[1.0625rem] font-semibold text-white" title={group}>{group}</h2>
        <span className="inline-flex h-8 shrink-0 items-center gap-2 rounded-full border border-white/[0.08] pl-2 pr-3 text-[0.75rem] text-slate-300">
          <CircleCheckBig size={15} aria-hidden className={pct === 1 ? 'text-emerald-400' : 'text-slate-400'} /><span className="tabular-nums">{a.doneN(done, all.length)}</span>
          <span aria-hidden className="hidden h-1.5 w-16 overflow-hidden rounded-full bg-white/[0.08] sm:block"><span className="block h-full origin-left rounded-full bg-emerald-400 transition-transform duration-300 ease-out" style={{ transform: `scaleX(${pct})` }} /></span>
        </span>
      </header>
      <ul className="mt-3 pl-1">{tasks.map((t, i) => <Row key={t.key} task={t} today={today} last={i === tasks.length - 1} onChange={onChange} />)}</ul>
    </article>)
}
