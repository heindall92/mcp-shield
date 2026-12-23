import { useEffect, useMemo, useState } from 'react'
import { CalendarDays, FileDown, ListTodo, ArrowRight, FlaskConical, X } from 'lucide-react'
import { scanConfig, parseConfig } from '../../engine/scanner'
import { mergeTools } from '../../engine/toolsImport'
import { gate } from '../../engine/exportGate'
import { download } from '../../engine/sarifExporter'
import { scanHarness } from '../../harness/scan'
import type { HarnessState } from '../harness/state'
import type { McpToolDefinition } from '../../types/mcp.types'
import { buildPlan, isoDay, planMarkdown, readPlan, rememberPlan, SLA_DAYS, toIcs, unfoldIcs, writePlan, type PlanSource, type PlanTask } from '../../plan/plan'
import { usePrefs } from '../../i18n/prefs'
import { appStrings } from '../../i18n/app'
import { signature, useProfile } from '../../i18n/profile'
import { useToast } from '../ui/toast'
import { Segmented } from '../ui/Segmented'
import { Tip } from '../ui/Tip'
import { CalendarCard } from './CalendarCard'
import { TaskCard } from './TaskCard'
import './plan.css'

type Filter = 'all' | 'open' | 'late'

export function PlanView({ text, tools, harness, onAudit, onDemo }: { text: string; tools: Record<string, McpToolDefinition[]>; harness: HarnessState; onAudit: () => void; onDemo: () => void }) {
  const { lang, t } = usePrefs(), a = appStrings(lang), toast = useToast(), profile = useProfile()
  const [today] = useState(() => isoDay(new Date()))
  const [state, setState] = useState(readPlan)
  const [filter, setFilter] = useState<Filter>('all')
  const [day, setDay] = useState<string | null>(null)
  const analysed = !!text.trim() || harness.files.length > 0
  const broken = useMemo(() => !!text.trim() && !parseConfig(text, lang).config, [text, lang])
  const sources = useMemo<PlanSource[]>(() => {
    const cfg = text.trim() ? parseConfig(text, lang).config : undefined
    const mcp = cfg ? scanConfig(mergeTools(cfg, tools), lang).findings.map(f => ({ ruleId: f.ruleId, severity: f.severity, title: f.title, group: f.server, location: f.location, fix: f.remediation })) : []
    const files = harness.files.length ? scanHarness(harness.files, lang).findings.map(f => ({ ruleId: f.ruleId, severity: f.severity, title: f.title, group: f.file, location: `${f.file}:${f.line}`, fix: f.remediation })) : []
    return [...mcp, ...files]
  }, [text, tools, harness, lang])
  const files = useMemo(() => new Set(harness.files.map(f => f.name)), [harness])
  const tasks = useMemo(() => buildPlan(sources, state, today), [sources, state, today])
  // The deadline of a new task is fixed the first time it is seen
  useEffect(() => { if (tasks.length) writePlan(rememberPlan(state, tasks)) }, [tasks, state])
  const change = (x: PlanTask) => setState(rememberPlan(state, tasks.map(k => (k.key === x.key ? x : k))))
  const shown = tasks.filter(x => (day ? x.due === day : true) && (filter === 'all' || (!x.done && (filter === 'open' || x.due < today))))
  const groups = [...new Set(shown.map(x => x.group))]
  const done = tasks.filter(x => x.done).length
  // `checked` is the same text without line folding, so the gate sees whole values
  const save = (name: string, content: string, mime: string, checked = content) => {
    const g = gate(checked)
    if (!g.ok) { toast(t.gateBlocked([...new Set(g.hits.map(h => h.kind))].join(', ')), 'error'); return }
    download(name, content, mime); toast(t.toastDownloaded(name))
  }
  const fmt = new Intl.DateTimeFormat(lang, { day: 'numeric', month: 'long' })
  return (
    <div data-testid="plan" data-state={broken ? 'broken' : tasks.length ? 'tasks' : 'empty'} className="space-y-5">
      <header>
        <p className="kicker">{a.planKicker}</p>
        <h1 className="display mt-1.5 text-white">{a.planTitle}</h1>
        <p className="mt-1.5 max-w-3xl text-[0.875rem] leading-relaxed text-slate-300">{a.planSub}</p>
      </header>
      {!tasks.length ? (
        <div className="card flex flex-col items-center gap-3 px-5 py-14 text-center">
          <span className="grid h-11 w-11 place-items-center rounded-[14px] border border-white/[0.08] bg-white/[0.04] text-slate-300"><ListTodo size={20} strokeWidth={1.7} aria-hidden /></span>
          <h2 className="text-[1.0625rem] font-semibold text-white">{broken ? a.planBroken : analysed ? a.planClean : a.planEmpty}</h2>
          {(broken || !analysed) && <p className="max-w-md text-sm leading-relaxed text-slate-400">{broken ? a.planBrokenBody : a.planEmptyBody}</p>}
          <div className="mt-1 flex flex-wrap justify-center gap-2"><button onClick={onAudit} className="btn-primary focus-ring">{a.planGo}<ArrowRight size={15} aria-hidden /></button>
            {!analysed && <button data-testid="plan-demo" onClick={onDemo} className="btn-secondary focus-ring"><FlaskConical size={15} aria-hidden />{a.planDemo}</button>}</div>
        </div>
      ) : (
        <div className="grid grid-cols-[minmax(0,1fr)] items-start gap-5 xl:grid-cols-[minmax(0,1fr)_22.5rem]">
          <div className="min-w-0 space-y-3">
            <div className="flex flex-wrap items-center gap-2">
              <Segmented size="sm" label={a.planTitle} value={filter} onChange={setFilter} options={[{ value: 'all', label: `${a.fAll} ${tasks.length}` }, { value: 'open', label: `${a.fOpen} ${tasks.length - done}` }, { value: 'late', label: `${a.fLate} ${tasks.filter(x => !x.done && x.due < today).length}` }]} />
              {day && <button data-testid="plan-day" onClick={() => setDay(null)} className="btn-chip focus-ring">{a.onlyDay(fmt.format(new Date(day + 'T12:00')))}<X size={13} aria-hidden /><span className="sr-only">{a.clearDay}</span></button>}
              <div className="flex gap-2 sm:ml-auto">
                <button data-testid="plan-ics" disabled={done === tasks.length} onClick={() => { const ics = toIcs(tasks, lang); save('mcp-shield-plan.ics', ics, 'text/calendar', unfoldIcs(ics)) }} className="btn-ghost focus-ring text-[0.8125rem]"><CalendarDays size={14} aria-hidden />{a.exportIcs}</button>
                <button data-testid="plan-md" onClick={() => save('mcp-shield-plan.md', planMarkdown(tasks, lang, signature(profile)), 'text/markdown')} className="btn-ghost focus-ring text-[0.8125rem]"><FileDown size={14} aria-hidden />{a.exportPlan}</button>
              </div>
            </div>
            {!shown.length && <p className="card px-4 py-8 text-center text-sm text-slate-400">{a.noneHere}</p>}
            {groups.map(g => <TaskCard key={g} group={g} file={files.has(g)} tasks={shown.filter(x => x.group === g)} all={tasks.filter(x => x.group === g)} today={today} onChange={change} />)}
          </div>
          <aside className="grid gap-3 md:grid-cols-[22.5rem_minmax(0,1fr)] xl:sticky xl:top-20 xl:grid-cols-1">
            <CalendarCard tasks={tasks} today={today} day={day} onDay={setDay} lang={lang} />
            <div className="card space-y-2 self-start p-4 text-[0.8125rem] leading-relaxed text-slate-300">
              <h2 className="flex items-center gap-1 text-[0.9375rem] font-semibold text-white">{a.sla}<Tip about={a.sla} text={a.tips.plan} /></h2>
              <p>{a.slaText(SLA_DAYS)}</p><p className="text-slate-400">{a.planNote}</p>
            </div>
          </aside>
        </div>)}
    </div>
  )
}
