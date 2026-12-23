import { lazy, Suspense, useCallback, useDeferredValue, useEffect, useMemo, useState } from 'react'
import { Shield, Swords, ScanSearch, Landmark, Sun, Moon, Languages, Search, CircleHelp, Upload, Printer, RotateCcw, Keyboard, ShieldCheck, Info, FlaskConical, FolderGit2, Fingerprint, Workflow, FileScan, ListTodo, Menu, UserRound, ListChecks } from 'lucide-react'
import { Auditor } from './components/auditor/Auditor'
import { IntegrityProvider } from './components/integrity/IntegrityContext'
import { EMPTY_HARNESS, type HarnessState } from './components/harness/state'
import { hsStrings } from './i18n/harness'
const HarnessView = lazy(() => import('./components/harness/HarnessView').then(m => ({ default: m.HarnessView })))
const Simulator = lazy(() => import('./components/simulator/Simulator').then(m => ({ default: m.Simulator })))
const Governance = lazy(() => import('./components/governance/Governance').then(m => ({ default: m.Governance })))
const Help = lazy(() => import('./components/help/Help').then(m => ({ default: m.Help })))
const PlanView = lazy(() => import('./components/plan/PlanView').then(m => ({ default: m.PlanView })))
const IntegrityView = lazy(() => import('./components/integrity/IntegrityView').then(m => ({ default: m.IntegrityView })))
import { ZeroTelemetryModal } from './components/ui/ZeroTelemetry'
import { Segmented } from './components/ui/Segmented'
import { MobileTabs, MobileMenu, BottomTabs } from './components/ui/MobileBar'
import { Sidebar, MoreView, type NavSection } from './components/ui/Sidebar'
import { ProfileDialog } from './components/ui/ProfileDialog'
import { appStrings } from './i18n/app'
import { profileChanged } from './i18n/profile'
import { scanConfig, parseConfig, ALL_RULES } from './engine/scanner'
import { mergeTools } from './engine/toolsImport'
import type { McpToolDefinition } from './types/mcp.types'
import { ErrorBoundary } from './components/ui/ErrorBoundary'
import { CommandPalette, type Command } from './components/ui/CommandPalette'
import { ConfirmDialog } from './components/ui/ConfirmDialog'
import { AccentPicker } from './components/ui/AccentPicker'
import { useToast } from './components/ui/toast'
import { clearAppStorage } from './i18n/storage'
import { usePrefs } from './i18n/prefs'
import { sampleConfigs } from './data/sampleConfigs'
import { REPO, VERSION, modKey, OPEN_FILE_EVENT } from './meta'

type Tab = 'auditor' | 'integridad' | 'harness' | 'plan' | 'simulador' | 'gobernanza' | 'ayuda' | 'mas'
const IDS: Tab[] = ['auditor', 'integridad', 'harness', 'plan', 'simulador', 'gobernanza', 'ayuda', 'mas']
const parseHash = (): { tab: Tab; section?: string } => {
  const [h, section] = location.hash.slice(1).split('/')
  return { tab: IDS.find(t => t === h) ?? 'auditor', section }
}
const typing = (el: EventTarget | null) => el instanceof HTMLElement && (el.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(el.tagName))

export default function App() {
  const { t, lang, setLang, theme, setTheme, accent, setAccent } = usePrefs()
  const toast = useToast()
  const [route, setRoute] = useState(parseHash)
  const tab = route.tab
  const a = appStrings(lang)
  const [modal, setModal] = useState(false)
  const [profile, setProfile] = useState(false)
  const [palette, setPalette] = useState(false)
  const [confirmReset, setConfirmReset] = useState(false)
  // User input lives only in memory: never persisted to storage, never logged.
  const [text, setText] = useState('')
  // tools/list inventories by server, shared by the Auditor and the plan. Memory only.
  const [tools, setTools] = useState<Record<string, McpToolDefinition[]>>({})
  const [epoch, setEpoch] = useState(0)
  const [autoRun, setAutoRun] = useState(false)
  // Harness-Shield files: memory only, like the Auditor text.
  const [harness, setHarness] = useState<HarnessState>(EMPTY_HARNESS)
  const resetAll = useCallback(() => { setText(''); setTools({}); setHarness(EMPTY_HARNESS); clearAppStorage(); profileChanged(); setEpoch(e => e + 1); toast(t.toastReset) }, [toast, t, setText, setTools, setHarness, setEpoch])

  useEffect(() => { const h = () => setRoute(parseHash()); addEventListener('hashchange', h); return () => removeEventListener('hashchange', h) }, [])
  const go = useCallback((x: Tab, section?: string) => {
    history.replaceState(null, '', `#${x}${section ? '/' + section : ''}`); setRoute({ tab: x, section }); setAutoRun(false)
    if (section) requestAnimationFrame(() => document.getElementById(`h-${section}`)?.scrollIntoView({ block: 'start' })); else scrollTo({ top: 0 })
  }, [setRoute, setAutoRun])
  useEffect(() => { if (route.section) requestAnimationFrame(() => document.getElementById(`h-${route.section}`)?.scrollIntoView({ block: 'start' })) }, []) // eslint-disable-line react-hooks/exhaustive-deps

  const loadDemo = useCallback((id: string) => {
    const s = sampleConfigs.find(x => x.id === id); if (!s) return
    setText(JSON.stringify(s.config, null, 2)); go('auditor'); toast(t.toastDemo(lang === 'en' ? s.labelEn : s.label))
  }, [go, toast, t, lang, setText])
  const toggleTheme = useCallback(() => setTheme(theme === 'dark' ? 'light' : 'dark'), [theme, setTheme])
  const toggleLang = useCallback(() => setLang(lang === 'es' ? 'en' : 'es'), [lang, setLang])

  const audit = { value: 'auditor' as Tab, label: t.tabAudit, Icon: ScanSearch }, integ = { value: 'integridad' as Tab, label: t.tabInt, Icon: Fingerprint }, harn = { value: 'harness' as Tab, label: t.tabHarness, Icon: FileScan }
  const sim = { value: 'simulador' as Tab, label: t.tabSim, Icon: Swords }, gov = { value: 'gobernanza' as Tab, label: t.tabGov, Icon: Landmark }, help = { value: 'ayuda' as Tab, label: t.tabHelp, Icon: CircleHelp }
  const deferred = useDeferredValue(text)
  const pending = useMemo(() => { const cfg = deferred.trim() ? parseConfig(deferred, lang).config : undefined; return cfg ? scanConfig(mergeTools(cfg, tools), lang).findings.length : 0 }, [deferred, tools, lang])
  const plan = { value: 'plan' as Tab, label: a.tabPlan, Icon: ListTodo, badge: pending }
  const tabs = [audit, integ, harn, plan, sim, gov]
  const sections: NavSection<Tab>[] = [{ title: a.secAnalyse, items: [audit, integ, harn] }, { title: a.secPlan, items: [plan] }, { title: a.secLearn, items: [sim, gov, help] }]
  const commands: Command[] = useMemo(() => [
    ...tabs.map((x, i) => ({ id: `go-${x.value}`, group: t.grpGo, label: x.label, Icon: x.Icon, run: () => go(x.value), hint: String(i + 1) })),
    { id: 'go-ayuda', group: t.grpGo, label: t.tabHelp, Icon: CircleHelp, run: () => go('ayuda'), hint: '7' },
    { id: 'open', group: t.grpAct, label: t.cmdOpen, Icon: Upload, run: () => { go('auditor'); requestAnimationFrame(() => dispatchEvent(new Event(OPEN_FILE_EVENT))) }, keywords: 'json file archivo import' },
    { id: 'print', group: t.grpAct, label: t.cmdPrint, Icon: Printer, run: () => { go('auditor'); setTimeout(() => print(), 50) }, keywords: 'pdf report informe' },
    { id: 'reset', group: t.grpAct, label: t.resetBtn, Icon: RotateCcw, run: () => setConfirmReset(true), keywords: 'clear limpiar borrar' },
    ...sampleConfigs.map(s => ({ id: `demo-${s.id}`, group: t.grpDemo, label: lang === 'en' ? s.labelEn : s.label, Icon: FlaskConical, run: () => loadDemo(s.id), keywords: 'demo ejemplo example sample' })),
    { id: 'demo-harness', group: t.grpDemo, label: hsStrings(lang).samples + ' · Harness-Shield', Icon: FileScan, run: () => { void Promise.all([import('./harness/samples'), import('./harness/intake')]).then(([{ HARNESS_SAMPLES }, { detectKind }]) => { setHarness({ files: HARNESS_SAMPLES.map(f => ({ ...f, kind: detectKind(f.name, f.text) })), rejected: [] }); go('harness') }) }, keywords: 'harness skill claude agents cursorrules hooks demo ejemplo example sample' },
    { id: 'profile', group: t.grpPrefs, label: a.profileTitle, Icon: UserRound, run: () => setProfile(true), keywords: 'profile perfil nombre name' },
    { id: 'theme', group: t.grpPrefs, label: t.cmdTheme(theme === 'dark'), Icon: theme === 'dark' ? Sun : Moon, run: toggleTheme, hint: 'T', keywords: 'theme tema dark light' },
    { id: 'lang', group: t.grpPrefs, label: t.cmdLang, Icon: Languages, run: toggleLang, hint: 'L', keywords: 'language idioma' },
    { id: 'keys', group: t.grpHelp, label: t.cmdShortcuts, Icon: Keyboard, run: () => go('ayuda', 'atajos'), hint: '?' },
    { id: 'privacy', group: t.grpHelp, label: t.cmdPrivacy, Icon: ShieldCheck, run: () => go('ayuda', 'privacidad') },
    { id: 'zero', group: t.grpHelp, label: t.cmdZero, Icon: ShieldCheck, run: () => setModal(true) },
    { id: 'legal', group: t.grpHelp, label: t.hLegal, Icon: ShieldCheck, run: () => go('ayuda', 'legal'), keywords: 'legal privacy privacidad licencia license warranty garantía' },
    { id: 'credits', group: t.grpHelp, label: t.hCredits, Icon: Info, run: () => go('ayuda', 'creditos'), keywords: 'credits créditos lucide license' },
    { id: 'eco', group: t.grpHelp, label: t.hEco, Icon: Workflow, run: () => go('ayuda', 'ecosistema'), keywords: 'rosetta ctem-nexus grc ecosistema ecosystem sarif' },
    { id: 'about', group: t.grpHelp, label: t.cmdAbout, Icon: Info, run: () => go('ayuda', 'acerca'), keywords: 'autor author linkedin portfolio' },
    ...ALL_RULES.flatMap(x => [{ id: x.id, name: x.name }, ...(x.emits ?? [])]).map(x => ({ id: `rule-${x.id}`, group: a.grpRules, label: `${x.id} · ${x.name[lang]}`, Icon: ListChecks, run: () => go('ayuda', 'reglas') })),
  ], [t, lang, theme, go, loadDemo, toggleTheme, toggleLang]) // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && !e.altKey && e.key.toLowerCase() === 'k') { e.preventDefault(); setPalette(p => !p); return }
      if (e.metaKey || e.ctrlKey || e.altKey || typing(e.target) || document.querySelector('dialog[open]')) return
      if (e.key === '/') { e.preventDefault(); const q = document.getElementById('help-q'); if (q && tab === 'ayuda') q.focus(); else setPalette(true) }
      else if (e.key === '?') { e.preventDefault(); go('ayuda', 'atajos') }
      else if (/^[1-7]$/.test(e.key)) go(IDS[Number(e.key) - 1])
      else if (e.key === 't' || e.key === 'T') toggleTheme()
      else if (e.key === 'l' || e.key === 'L') toggleLang()
    }
    addEventListener('keydown', onKey); return () => removeEventListener('keydown', onKey)
  }, [tab, go, toggleTheme, toggleLang])

  return (
    <div className="min-h-full pb-[calc(4.5rem+env(safe-area-inset-bottom))] sm:pb-0 lg:pl-60 print:!p-0">
      <a href="#main" className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-50 focus:rounded-lg focus:bg-elevated focus:px-3 focus:py-2 focus:text-white">{lang === 'es' ? 'Saltar al contenido' : 'Skip to content'}</a>
      <div aria-hidden className="pointer-events-none fixed inset-x-0 top-0 h-[26rem] bg-[radial-gradient(60%_60%_at_50%_0%,rgb(var(--slate-400)/0.07),transparent)] print:hidden" />
      <Sidebar sections={sections} value={tab} onChange={x => go(x)} onHome={() => go('auditor')} onZero={() => setModal(true)} onProfile={() => setProfile(true)} />
      <header className="sticky top-0 z-20 border-b border-white/[0.06] bg-canvas/75 backdrop-blur-xl">
        <div className="mx-auto flex max-w-[87.5rem] items-center gap-2 px-3 py-2.5 lg:min-h-[3.75rem] min-[360px]:px-4 sm:gap-3 sm:px-6">
          <a href="#auditor" onClick={e => { e.preventDefault(); go('auditor') }} className="focus-ring flex shrink-0 items-center gap-2 rounded-lg sm:gap-2.5 lg:hidden">
            <div className="grid h-8 w-8 place-items-center rounded-[10px] bg-accent text-accent-ink shadow-[inset_0_1px_0_rgb(var(--white)/0.18)]"><Shield size={16} strokeWidth={2.2} aria-hidden /></div>
            <span className="whitespace-nowrap text-[0.9375rem] font-semibold tracking-[-0.01em] text-white">MCP-Shield</span>
          </a>
          <div className="ml-auto flex min-w-0 items-center gap-1.5 sm:gap-2 lg:ml-0 lg:flex-1 lg:[&>:nth-child(3)]:ml-auto">
            <button data-testid="seal-mobile" onClick={() => setModal(true)} aria-label={t.badgeLong} title={t.badgeLong}
              className="press focus-ring inline-flex h-8 shrink-0 items-center gap-1 whitespace-nowrap rounded-full border border-emerald-400/30 bg-emerald-400/[0.08] px-2 text-[0.6875rem] font-semibold text-emerald-200 lg:hidden">
              <ShieldCheck size={14} aria-hidden /><span>0 egress</span>
            </button>
            <button data-testid="search-pill" onClick={() => setPalette(true)} aria-label={t.search} aria-keyshortcuts="Control+K Meta+K"
              className="press focus-ring inline-flex h-8 w-8 shrink-0 items-center justify-center gap-2 rounded-full border border-white/[0.08] bg-white/[0.03] text-[0.8125rem] sm:w-auto sm:px-2.5 lg:w-72 lg:justify-start lg:px-3 text-slate-400 hover:bg-white/[0.06] hover:text-white">
              <Search size={14} aria-hidden /><span className="hidden lg:inline">{t.search}</span><span className="hidden sm:inline-flex lg:ml-auto"><kbd className="kbd whitespace-nowrap">{modKey()} K</kbd></span>
            </button>
            <div className="hidden items-center gap-1.5 sm:flex"><Languages size={15} strokeWidth={1.8} className="hidden text-slate-400 lg:block" aria-hidden />
              <Segmented size="sm" label={t.langLabel} value={lang} onChange={setLang} options={[{ value: 'es', label: 'ES' }, { value: 'en', label: 'EN' }]} /></div>
            <div className="hidden sm:block"><Segmented size="sm" iconOnly label={t.themeLabel} value={theme} onChange={setTheme}
              options={[{ value: 'light', label: t.themeLight, Icon: Sun }, { value: 'dark', label: t.themeDark, Icon: Moon }]} /></div>
            <AccentPicker value={accent} onChange={setAccent} names={t.accentNames} theme={theme} label={t.accentLabel} />
            <button data-testid="help-btn" onClick={() => go('ayuda')} aria-label={t.tabHelp} aria-current={tab === 'ayuda' ? 'page' : undefined} title={`${t.tabHelp} (?)`}
              className={`press focus-ring hidden h-8 w-8 place-items-center rounded-full sm:grid lg:hidden border border-white/[0.08] hover:bg-white/[0.06] hover:text-white ${tab === 'ayuda' ? 'bg-white/[0.08] text-white' : 'bg-white/[0.03] text-slate-400'}`}><CircleHelp size={16} aria-hidden /></button>
            <MobileMenu label={lang === 'es' ? 'Más opciones' : 'More options'} lang={lang} setLang={setLang} theme={theme} setTheme={setTheme} accent={accent} setAccent={setAccent} onHelp={() => go('ayuda')} onZero={() => setModal(true)} onProfile={() => setProfile(true)} t={{ ...t, profile: a.profileTitle }} />
          </div>
        </div>
        <nav aria-label={t.navLabel} className="hidden border-t border-white/[0.05] sm:block lg:hidden"><MobileTabs label={t.navLabel} options={tabs} value={tabs.some(x => x.value === tab) ? tab : null} onChange={x => go(x)} /></nav>
      </header>
      <main id="main" tabIndex={-1} className="relative mx-auto max-w-[87.5rem] px-4 py-5 outline-none sm:px-6 sm:py-7">
        <IntegrityProvider key={epoch}>
        <ErrorBoundary lang={lang} resetKey={`${tab}-${epoch}`} onReset={resetAll}>
          {tab === 'auditor' && <Auditor key={epoch} text={text} setText={setText} inv={tools} setInv={setTools} onPlan={() => go('plan')} onReset={resetAll} onLoadDemo={loadDemo} onAttack={() => { go('simulador'); setAutoRun(true) }} />}
          <Suspense fallback={<p role="status" className="text-[0.8125rem] text-slate-400">…</p>}>
            {tab === 'integridad' && <IntegrityView key={epoch} />}
            {tab === 'harness' && <HarnessView state={harness} setState={setHarness} />}
            {tab === 'plan' && <PlanView key={epoch} text={text} tools={tools} harness={harness} onAudit={() => go('auditor')} onDemo={() => { const s = sampleConfigs[0]; setText(JSON.stringify(s.config, null, 2)); toast(t.toastDemo(lang === 'en' ? s.labelEn : s.label)) }} />}
            {tab === 'simulador' && <Simulator autoRun={autoRun} onAudit={j => { setText(j); go('auditor') }} />}
            {tab === 'gobernanza' && <Governance />}
            {tab === 'ayuda' && <Help initial={route.section} />}
          </Suspense>
          {tab === 'mas' && <MoreView sections={[{ title: a.secLearn, items: [sim, gov, help] }]} onChange={x => go(x)} onProfile={() => setProfile(true)} />}
        </ErrorBoundary>
        </IntegrityProvider>
      </main>
      <footer className="mx-auto flex max-w-[87.5rem] flex-wrap items-center gap-x-4 gap-y-2 px-4 pb-8 sm:px-6 text-[0.75rem] text-slate-400">
        <p className="w-full min-w-0 leading-relaxed sm:w-auto sm:flex-1">{t.footer}</p>
        <span>v{VERSION}</span>
        <a href={REPO} target="_blank" rel="noopener noreferrer" className="focus-ring inline-flex items-center gap-1 rounded hover:text-white"><FolderGit2 size={13} aria-hidden />GitHub</a>
        <a href="#ayuda/legal" onClick={e => { e.preventDefault(); go('ayuda', 'legal') }} className="focus-ring rounded hover:text-white">{t.hLegal}</a>
        <a href="#ayuda/creditos" onClick={e => { e.preventDefault(); go('ayuda', 'creditos') }} className="focus-ring rounded hover:text-white">{t.hCredits}</a>
        <a href="#ayuda/atajos" onClick={e => { e.preventDefault(); go('ayuda', 'atajos') }} className="focus-ring rounded hover:text-white">{t.hKeys}</a>
      </footer>
      <BottomTabs label={t.navLabel} value={tab === 'simulador' || tab === 'gobernanza' || tab === 'ayuda' ? 'mas' : tab} onChange={x => go(x)} options={[
        audit, plan, integ, { ...harn, label: t.tabHarnessShort }, { value: 'mas', label: a.more, Icon: Menu }]} />
      <ProfileDialog open={profile} onClose={() => setProfile(false)} />
      <ZeroTelemetryModal open={modal} onClose={() => setModal(false)} />
      <CommandPalette open={palette} onClose={() => setPalette(false)} commands={commands} title={t.palTitle} placeholder={t.search} empty={t.palEmpty} hint={t.palHint} />
      <ConfirmDialog open={confirmReset} title={t.resetTitle} body={t.resetBody} confirm={t.resetConfirm} cancel={t.cancel} onConfirm={() => { resetAll(); go('auditor') }} onClose={() => setConfirmReset(false)} />
    </div>
  )
}
