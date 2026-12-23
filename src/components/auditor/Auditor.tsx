import { useDeferredValue, useEffect, useMemo, useRef, useState, type Dispatch, type SetStateAction } from 'react'
import { Workflow, ListTodo, FileJson, Upload, FileDown, FileCode2, Container, Lock, Copy, Check, RotateCcw, FlaskConical, Info, Printer, X, Sparkles, ShieldCheck, ShieldAlert, ShieldX, Swords, ArrowRight, ChevronDown } from 'lucide-react'
import { scanText, scanConfig, parseConfig } from '../../engine/scanner'
import { hardeningVerdict, removedServers, removalReason, dockerSnippet } from '../../engine/remediator'
import { gate } from '../../engine/exportGate'
import { mergeTools } from '../../engine/toolsImport'
import { getOwn, hasOwn } from '../../engine/ownKeys'
import type { McpToolDefinition } from '../../types/mcp.types'
import { CoveragePanel } from './CoveragePanel'
import { ToolsImport } from './ToolsImport'
import { toSarif, toMarkdown, download } from '../../engine/sarifExporter'
import { toEcosystem } from '../../engine/ecosystemExporter'
import { redactValue } from '../../engine/redact'
import { visible } from '../../engine/rules/smugglingRules'
import { MAX_INPUT_BYTES } from '../../engine/parse'
import { sampleConfigs } from '../../data/sampleConfigs'
import { FindingCard } from './FindingCard'
import { DiffView } from './DiffView'
import { RiskMeter } from './RiskMeter'
import { usePrefs } from '../../i18n/prefs'
import { Segmented } from '../ui/Segmented'
import { ConfirmDialog } from '../ui/ConfirmDialog'
import { useToast } from '../ui/toast'
import { DropZone } from '../ui/DropZone'
import { Tip } from '../ui/Tip'
import { speaksRemote, toClientFormat } from '../../engine/clientFormat'
import { appStrings } from '../../i18n/app'
import { signature, useProfile } from '../../i18n/profile'
import { OPEN_FILE_EVENT, VERSION } from '../../meta'

const ACCEPT = '.json,.jsonc,.toml,application/json,application/toml'
const CLIENTS = ['Claude Desktop', 'Claude Code', 'Cursor', 'VS Code', 'Gemini CLI', 'Codex', 'Zed', 'OpenCode', 'Windsurf', 'Cline', 'Roo Code']
const OB_KEY = 'mcps-onboarded'
const seenOnboarding = () => { try { return localStorage.getItem(OB_KEY) === '1' } catch { return true } }

type Inventory = Record<string, McpToolDefinition[]>
/** Findings shown before "show all", so a long list does not bury the rest of the page. */
const FIRST = 8

export function Auditor({ text, setText, inv, setInv, onPlan, onReset, onLoadDemo, onAttack }: { text: string; setText: (t: string) => void; inv: Inventory; setInv: Dispatch<SetStateAction<Inventory>>; onPlan: () => void; onReset: () => void; onLoadDemo: (id: string) => void; onAttack?: () => void }) {
  const [obOpen, setObOpen] = useState(false)
  const { t, lang } = usePrefs(), a = appStrings(lang), profile = useProfile()
  const [all, setAll] = useState(false)
  const toast = useToast()
  const [onboard, setOnboard] = useState(() => !seenOnboarding())
  const dismissOnboard = () => { setOnboard(false); try { localStorage.setItem(OB_KEY, '1') } catch { /* private mode */ } }
  const [view, setView] = useState<'diff' | 'hardened' | 'docker'>('diff')
  const [copied, setCopied] = useState(false)
  const [confirm, setConfirm] = useState(false)
  const [drag, setDrag] = useState(false)
  const [fileErr, setFileErr] = useState('')
  const [fileName, setFileName] = useState('mcp.json')
  const fileRef = useRef<HTMLInputElement>(null)
  const copyTimer = useRef<number | undefined>(undefined)
  const [printedAt, setPrintedAt] = useState('')
  useEffect(() => { const h = () => setPrintedAt(new Date().toLocaleString(lang)); addEventListener('beforeprint', h); return () => removeEventListener('beforeprint', h) }, [lang])
  useEffect(() => () => window.clearTimeout(copyTimer.current), [])
  useEffect(() => { const h = () => fileRef.current?.click(); addEventListener(OPEN_FILE_EVENT, h); return () => removeEventListener(OPEN_FILE_EVENT, h) }, [])

  // Large pastes stay responsive: analysis runs on a deferred copy of the text.
  const input = useDeferredValue(text)
  const empty = input.trim() === ''
  const parsed = useMemo(() => (empty ? undefined : parseConfig(input, lang)), [input, lang, empty])
  const client = parsed?.client
  const cfg = useMemo(() => (parsed?.config ? mergeTools(parsed.config, inv) : undefined), [parsed, inv])
  const res = useMemo(() => (empty ? null : cfg ? { ...scanConfig(cfg, lang), warnings: parsed?.warnings } : scanText(input, lang)), [input, lang, empty, cfg, parsed])
  const verdict = useMemo(() => (cfg ? hardeningVerdict(cfg, lang, { remote: speaksRemote(client) }) : undefined), [cfg, lang, client])
  // Written back in the client's own format; the diff uses the common one so both sides can be compared
  const native = useMemo(() => (verdict ? toClientFormat(verdict.config, client) : { text: '', name: 'mcp.hardened.json', mime: 'application/json' }), [verdict, client])
  const hardened = native.text
  const canonical = useMemo(() => (verdict ? JSON.stringify(verdict.config, null, 2) : ''), [verdict])
  const removed = useMemo(() => (cfg ? removedServers(cfg).map(n => ({ n, why: removalReason(n, getOwn(cfg.mcpServers, n)!)! })) : []), [cfg])
  const docker = useMemo(() => (cfg ? dockerSnippet(cfg, lang) : ''), [cfg, lang])
  // The "before" view never renders raw secrets.
  const pretty = useMemo(() => (cfg ? visible(JSON.stringify(redactValue(cfg), null, 2), Infinity) : ''), [cfg])
  const hasRedaction = pretty.includes('[REDACTED]')
  // Final output gate: every export is re-checked for anything secret-shaped before it can leave the page.
  const outputs = useMemo(() => (res && !res.parseError && cfg ? {
    sarif: JSON.stringify(toSarif(res, fileName, lang, input), null, 2), eco: JSON.stringify(toEcosystem(res, fileName, lang, input), null, 2), md: toMarkdown(res, lang, signature(profile)), fixed: hardened, docker,
  } : undefined), [res, cfg, fileName, lang, input, hardened, docker, profile])
  const gates = useMemo(() => (outputs ? { sarif: gate(outputs.sarif), eco: gate(outputs.eco), md: gate(outputs.md), fixed: gate(outputs.fixed), docker: gate(outputs.docker) } : undefined), [outputs])
  const blocked = gates ? [...new Set(Object.values(gates).flatMap(g => g.hits.map(h => h.kind)))] : []

  const onFile = (f?: File | null) => {
    setFileErr('')
    if (!f) return
    if (f.size > MAX_INPUT_BYTES) { setFileErr(t.fileTooBig); return }
    const r = new FileReader()
    r.onload = () => { setFileName(f.name || 'mcp.json'); setText(String(r.result ?? '')) }
    r.onerror = () => setFileErr(t.fileRead)
    r.readAsText(f)
  }
  const copy = async () => {
    const out = view === 'docker' ? docker : hardened
    const g = gate(out)
    if (!g.ok) { toast(t.gateBlocked([...new Set(g.hits.map(h => h.kind))].join(', ')), 'error'); return }
    try { await navigator.clipboard.writeText(out) } catch { toast(t.toastCopyFail, 'error'); return }
    toast(t.toastCopied); setCopied(true); window.clearTimeout(copyTimer.current); copyTimer.current = window.setTimeout(() => setCopied(false), 1400)
  }
  const loadDemo = (id: string) => { setFileName('demo-mcp.json'); onLoadDemo(id) }
  const save = (name: string, content: string, mime: string) => {
    const g = gate(content)
    if (!g.ok) { toast(t.gateBlocked([...new Set(g.hits.map(h => h.kind))].join(', ')), 'error'); return }
    download(name, content, mime); toast(t.toastDownloaded(name))
  }
  const doReset = () => { setFileName('mcp.json'); setFileErr(''); setView('diff'); if (fileRef.current) fileRef.current.value = ''; onReset() }
  const disabled = !res || !!res.parseError

  return (
    <div className="space-y-4">
      <div>
        <p className="kicker">{t.audKicker}</p>
        <h1 className="display mt-1.5 text-white">{t.audTitle}</h1>
        <p className="mt-1 flex items-center gap-1.5 text-sm text-slate-400"><Lock size={13} className="text-emerald-400" aria-hidden />{t.audPrivacy}</p>
        {empty && onAttack && <button data-testid="attack-cta" onClick={onAttack} className="btn-tertiary focus-ring no-print mt-3 text-[0.8125rem]"><Swords size={14} strokeWidth={1.8} className="text-red-400" aria-hidden />{t.attackCta}<ArrowRight size={14} strokeWidth={1.8} aria-hidden /></button>}
      </div>
      <div className="print-only">
        <h1 className="text-xl font-semibold">{t.printTitle}</h1>
        <p className="text-sm">{t.printDate}: {printedAt} · {fileName} · MCP-Shield v{VERSION}</p>
        {signature(profile) && <p className="text-sm">{a.by}: {signature(profile)}</p>}
        <p className="text-sm">{t.printNote}</p>
      </div>
      {onboard && <section data-testid="onboarding" data-open={obOpen} aria-labelledby="ob-title" className="card no-print flex flex-col gap-3 px-3 py-1 sm:flex-row sm:items-start sm:p-4">
        <div className="flex items-center gap-2 sm:hidden">
          <button data-testid="ob-toggle" aria-expanded={obOpen} aria-controls="ob-steps" onClick={() => setObOpen(o => !o)} className="focus-ring flex min-h-[2.75rem] min-w-0 flex-1 items-center gap-2 rounded-lg text-left text-[0.8125rem] text-slate-200">
            <Sparkles size={15} strokeWidth={1.8} className="shrink-0" aria-hidden /><span className="font-semibold text-white">{t.obTitle}</span><span className="truncate text-slate-400">· {t.obShow}</span>
            <ChevronDown size={15} className={`ml-auto shrink-0 transition-transform duration-200 ${obOpen ? 'rotate-180' : ''}`} aria-hidden />
          </button>
          <button onClick={dismissOnboard} aria-label={t.obDismiss} className="focus-ring grid h-11 w-11 shrink-0 place-items-center rounded-lg text-slate-300 hover:text-white"><X size={16} aria-hidden /></button>
        </div>
        <span className="hidden h-8 w-8 shrink-0 place-items-center rounded-[10px] border border-white/[0.08] bg-white/[0.04] text-slate-200 sm:grid"><Sparkles size={15} strokeWidth={1.8} aria-hidden /></span>
        <div id="ob-steps" className={`min-w-0 flex-1 ${obOpen ? '' : 'hidden'} sm:block`}>
          <h2 id="ob-title" className="sr-only text-[0.9375rem] font-semibold text-white sm:not-sr-only">{t.obTitle}</h2>
          <ol className="grid sm:mt-2 gap-2 text-[0.8125rem] leading-relaxed text-slate-300 md:grid-cols-3">{t.obSteps.map((x, i) => <li key={x} className="flex gap-2"><span className="grid h-5 w-5 shrink-0 place-items-center rounded-full bg-white/[0.08] text-[0.6875rem] font-semibold text-white">{i + 1}</span>{x}</li>)}</ol>
        </div>
        <button onClick={dismissOnboard} className="btn-tertiary focus-ring hidden shrink-0 text-[0.75rem] sm:inline-flex"><X size={13} aria-hidden />{t.obDismiss}</button>
      </section>}
      <div data-testid="aud-actions" className="no-print flex flex-col gap-2 sm:flex-row sm:flex-wrap sm:items-center">
        <button onClick={() => fileRef.current?.click()} className="btn-primary focus-ring w-full justify-start text-[0.8125rem] sm:w-auto"><Upload size={14} strokeWidth={1.8} aria-hidden />{t.openFile}</button>
        <input ref={fileRef} type="file" accept={ACCEPT} className="hidden" onChange={e => onFile(e.target.files?.[0])} />
        <label className="btn-secondary w-full justify-start focus-within:ring-2 focus-within:ring-accent sm:w-auto">
          <FlaskConical size={14} strokeWidth={1.8} aria-hidden />
          <span className="sr-only">{t.loadDemo}</span>
          <select data-testid="demo-select" value="" onChange={e => loadDemo(e.target.value)} className="min-w-0 flex-1 cursor-pointer bg-transparent text-[0.8125rem] outline-none">
            <option value="" disabled>{t.loadDemo}</option>
            {sampleConfigs.map(s => <option key={s.id} value={s.id} className="bg-elevated text-slate-200">{lang === 'en' ? s.labelEn : s.label}</option>)}
          </select>
        </label>
        <button disabled={disabled} onClick={() => print()} className="btn-tertiary focus-ring w-full justify-start sm:ml-auto sm:w-auto"><Printer size={14} strokeWidth={1.8} aria-hidden />{t.print}</button>
        <button disabled={!text} onClick={() => setConfirm(true)} className="btn-tertiary focus-ring w-full justify-start sm:w-auto"><RotateCcw size={14} strokeWidth={1.8} aria-hidden />{t.resetBtn}</button>
      </div>

      <div className="grid grid-cols-[minmax(0,1fr)] items-start gap-4 xl:grid-cols-[minmax(0,1fr)_minmax(0,1.1fr)]">
        <section data-testid="editor-pane" onDragOver={e => { e.preventDefault(); setDrag(true) }} onDragLeave={() => setDrag(false)}
          onDrop={e => { e.preventDefault(); setDrag(false); onFile(e.dataTransfer.files?.[0]) }}
          className={`no-print relative flex h-80 flex-col overflow-hidden rounded-[18px] border bg-surface ${empty ? 'order-2 xl:order-none xl:h-[27rem]' : 'xl:sticky xl:top-20 xl:h-[calc(100dvh-7rem)] xl:max-h-[52rem]'} shadow-[inset_0_1px_0_rgb(var(--white)/0.04)] transition-colors ${drag ? 'border-emerald-400/60' : 'border-white/[0.07]'}`}>
          <header className="flex items-center gap-2 border-b border-white/5 px-4 py-2.5 text-[0.8125rem] font-semibold"><FileJson size={15} className="text-slate-400" aria-hidden />{a.edTitle}
            {parsed?.format && <span data-testid="detected-format" className="ml-auto truncate rounded-md bg-white/[0.06] px-2 py-0.5 font-mono text-[0.6875rem] font-normal text-slate-300"><span className="sr-only">{a.detected}: </span>{parsed.format}</span>}</header>
          <textarea data-testid="editor" value={text} onChange={e => setText(e.target.value)} spellCheck={false} autoComplete="off" aria-label={t.editor} placeholder={t.placeholder}
            className="scroll-thin min-h-0 flex-1 resize-none bg-transparent p-4 font-mono text-[0.75rem] leading-[1.6] text-slate-200 outline-none placeholder:text-slate-500" />
          {drag && <div className="pointer-events-none absolute inset-0 grid place-items-center bg-canvas/80 text-sm font-medium text-white">{t.dropHere}</div>}
          {(fileErr || res?.parseError) && <p role="alert" className="border-t border-red-400/25 bg-red-400/[0.07] px-4 py-2 text-[0.75rem] text-red-200">{fileErr || `${t.invalidJson}: ${res?.parseError}`}</p>}
          {!!res?.warnings?.length && <div className="border-t border-amber-300/20 bg-amber-300/[0.06] px-4 py-2 text-[0.75rem] text-amber-100">
            <b>{t.parseWarnings}:</b><ul className="mt-1 list-disc space-y-0.5 pl-4">{res.warnings.slice(0, 8).map((w, i) => <li key={i}>{w}</li>)}</ul></div>}
        </section>

        <section className="flex flex-col gap-3">
          {!res ? (
            <div data-testid="empty-state" className="space-y-3">
              <DropZone onFiles={f => onFile(f[0])} accept={ACCEPT} title={a.dzTitle} hint={a.dzHint} active={a.dzActive} done={a.dzDone} />
              <div className="card p-4 text-[0.8125rem] leading-relaxed text-slate-400">
                <h2 className="font-medium text-white">{a.dzFormats}</h2>
                <ul className="mt-2 flex flex-wrap gap-1.5">{CLIENTS.map(c => <li key={c} className="rounded-md bg-white/[0.06] px-2 py-0.5 text-[0.75rem] text-slate-300">{c}</li>)}</ul>
                <p className="mt-2.5">{t.emptyBody}</p>
              </div>
            </div>
          ) : <>
            <div className="card space-y-3 p-4">
              <div className="flex items-start gap-1"><div className="min-w-0 flex-1"><RiskMeter score={res.riskScore} grade={res.grade} label={t.score(res.riskScore, res.grade)} gradeWord={t.grade} riskWord={t.riskWord} /></div><Tip about={t.riskWord} text={a.tips.score} /></div>
              <div className="min-w-0">
                <div className="text-sm font-semibold text-white" aria-live="polite">{res.findings.length ? t.findingsIn(res.findings.length, res.serversScanned) : res.parseError ? t.waiting : !res.complete ? t.notClean : t.clean}</div>
                <div className="mt-2 flex flex-wrap gap-1.5 text-[0.6875rem] font-medium">
                  {(['critical', 'high', 'medium', 'low'] as const).map(k => <span key={k} className={`sev-${k} rounded-md px-1.5 py-0.5`}>{t.sevNames[k]} {res.counts[k]}</span>)}
                </div>
                {res.findings.length > 0 && <button data-testid="make-plan" onClick={onPlan} className="btn-secondary focus-ring mt-3 text-[0.8125rem]"><ListTodo size={14} strokeWidth={1.8} aria-hidden />{a.makePlan}</button>}
                <div className="mt-3 flex flex-wrap gap-2">
                  <button disabled={disabled || !gates?.sarif.ok} onClick={() => outputs && save('mcp-shield.sarif', outputs.sarif, 'application/sarif+json')} className="btn-ghost focus-ring text-[0.75rem]"><FileCode2 size={14} aria-hidden />SARIF</button>
                  <button data-testid="export-eco" title={t.ecoBtnTitle} disabled={disabled || !gates?.eco.ok} onClick={() => outputs && save('mcp-shield.ecosistema.json', outputs.eco, 'application/json')} className="btn-ghost focus-ring text-[0.75rem]"><Workflow size={14} aria-hidden />{t.ecoBtn}</button>
                  <button disabled={disabled || !gates?.md.ok} onClick={() => outputs && save('mcp-shield-report.md', outputs.md, 'text/markdown')} className="btn-ghost focus-ring text-[0.75rem]"><FileDown size={14} aria-hidden />Markdown</button>
                  <button disabled={!cfg || !gates?.fixed.ok} onClick={() => save(native.name, native.text, native.mime)} className="btn-ghost focus-ring text-[0.75rem]"><FileJson size={14} aria-hidden />{t.hardenedJson}</button>
                  <button disabled={!cfg || !gates?.docker.ok} onClick={() => save('docker-compose.mcp-sandbox.yml', docker, 'application/yaml')} className="btn-ghost focus-ring text-[0.75rem]"><Container size={14} aria-hidden />Docker</button>
                </div>
                <p data-testid="eco-hint" className="mt-2.5 flex items-start gap-1.5 text-[0.75rem] text-slate-400"><Workflow size={13} className="mt-[0.2rem] shrink-0 text-accent" aria-hidden />
                  <span>{t.ecoHint} <a href="#ayuda/ecosistema" onClick={e => { e.preventDefault(); location.hash = 'ayuda/ecosistema' }} className="focus-ring rounded font-medium text-accent hover:underline">{t.ecoHow}</a></span></p>
              </div>
            </div>
 {blocked.length > 0 && <p role="alert" data-testid="gate-blocked" className="rounded-lg border border-red-400/25 bg-red-400/[0.07] px-3 py-2 text-[0.75rem] text-red-200"><b>{t.gateTitle}:</b> {t.gateBlocked(blocked.join(', '))}</p>}
            <div data-testid="findings" className="space-y-2">
              {res.findings.map((f, i) => <div key={`${f.ruleId}-${f.location}-${i}`} className={i >= FIRST && !all ? 'print-only' : undefined}><FindingCard f={f} /></div>)}
              {res.findings.length > FIRST && <button data-testid="show-all" onClick={() => setAll(x => !x)} aria-expanded={all} className="no-print btn-tertiary focus-ring w-full justify-center">{all ? a.showLess : a.showAll(res.findings.length)}</button>}
            </div>
          </>}
        </section>
      </div>
      {res && <div className="grid grid-cols-[minmax(0,1fr)] items-start gap-4 xl:grid-cols-2">
            <CoveragePanel res={res} />
            {cfg && <ToolsImport servers={Object.keys(cfg.mcpServers)} imported={Object.fromEntries(Object.entries(inv).filter(([k]) => hasOwn(cfg.mcpServers, k)))}
              onImport={(sv, tools) => setInv(p => ({ ...p, [sv]: tools }))} onRemove={sv => setInv(p => { const n = { ...p }; delete n[sv]; return n })} />}
      </div>}

      {cfg && <section className="overflow-hidden rounded-[18px] border border-white/[0.07] bg-surface shadow-[inset_0_1px_0_rgb(var(--white)/0.04)]">
        <header className="flex flex-wrap items-center gap-2 border-b border-white/5 px-3 py-2">
          <Segmented size="sm" label={t.diffTab} value={view} onChange={setView} options={[{ value: 'diff', label: t.diffTab }, { value: 'hardened', label: t.fixedTab }, { value: 'docker', label: t.dockerTab }]} />
          {view === 'docker' && <Tip about={t.dockerTab} text={a.tips.compose} />}
          {view === 'hardened' && parsed?.format && <span className="text-[0.75rem] text-slate-400">{a.hardNative(parsed.format)}</span>}
          <button onClick={copy} className="press focus-ring ml-auto flex items-center gap-1 rounded-lg px-2 py-1.5 text-xs text-slate-400 hover:text-white">{copied ? <Check size={13} className="text-emerald-400" aria-hidden /> : <Copy size={13} aria-hidden />}{copied ? t.copied : t.copy}</button>
        </header>
        {verdict && <div data-testid="hardening-status" data-status={verdict.status} role="status" className={`border-b px-4 py-2.5 text-[0.75rem] ${verdict.status === 'hardened' ? 'border-emerald-400/20 bg-emerald-400/[0.06] text-emerald-100' : 'border-amber-300/25 bg-amber-300/[0.07] text-amber-100'}`}>
          <p className="flex items-center gap-1.5 font-medium">{verdict.status === 'hardened' ? <ShieldCheck size={14} aria-hidden /> : <ShieldAlert size={14} aria-hidden />}{verdict.status === 'hardened' ? t.hvHardened : t.hvPartial(verdict.remaining.length)}<Tip about={t.fixedTab} text={a.tips.hardened} /></p>
          {verdict.remaining.length > 0 && <ul className="mt-1.5 space-y-0.5 pl-5">{verdict.remaining.slice(0, 8).map(f => <li key={f.id} className="flex gap-1.5"><ShieldX size={12} className="mt-0.5 shrink-0" aria-hidden /><span><code>{f.ruleId}</code> · {f.server}: {f.title}</span></li>)}</ul>}
          {([['apinet', a.nApinet], ['bridge', a.nBridge], ['local', a.nLocal]] as const).map(([k, label]) => { const who = [...new Set(verdict.notes.filter(n => n.kind === k).map(n => n.server))]; return who.length > 0 && <p key={k} data-testid={`hv-${k}`} className="mt-1.5 pl-5">{label}: <b className="font-medium [overflow-wrap:anywhere]">{who.join(', ')}</b>.</p> })}
          {verdict.notes.some(n => n.kind === 'network') && <p className="mt-1.5 pl-5">{t.hvNetwork}</p>}
          {verdict.notes.some(n => n.kind === 'image') && <p data-testid="hv-image" className="mt-1.5 pl-5">{t.hvImage}: <code className="break-all">{[...new Set(verdict.notes.filter(n => n.kind === 'image').map(n => n.flag))].join(' · ')}</code></p>}
          {verdict.notes.some(n => n.kind === 'dropped') && <p className="mt-1.5 pl-5">{t.hvDropped}: <code className="break-all">{[...new Set(verdict.notes.filter(n => n.kind === 'dropped').map(n => n.flag))].join(' · ')}</code></p>}
        </div>}
        {removed.length > 0 && <p className="border-b border-red-400/20 bg-red-400/[0.06] px-4 py-2 text-[0.75rem] text-red-200">{a.removed}: {removed.map((x, i) => <span key={x.n}>{i > 0 && ', '}<b>{x.n}</b> ({a.removedWhy[x.why]})</span>)}</p>}
        {hasRedaction && <p className="flex items-center gap-1.5 border-b border-white/[0.05] px-4 py-2 text-[0.75rem] text-slate-300"><Info size={13} aria-hidden />{t.redactedNote}</p>}
        {view === 'diff' ? <DiffView before={pretty} after={canonical} />
          : <pre tabIndex={0} className="focus-ring scroll-thin max-h-[460px] overflow-auto p-4 font-mono text-[0.75rem] leading-[1.6] text-slate-200">{view === 'docker' ? docker : hardened}</pre>}
        <p className="border-t border-white/[0.05] px-4 py-2 text-[0.6875rem] text-slate-400">{t.pinNote}</p>
      </section>}
      <ConfirmDialog open={confirm} title={t.resetTitle} body={t.resetBody} confirm={t.resetConfirm} cancel={t.cancel} onConfirm={doReset} onClose={() => setConfirm(false)} />
    </div>
  )
}
