import type { LucideIcon } from 'lucide-react'
import { Shield, ShieldCheck, ChevronRight } from 'lucide-react'
import { usePrefs } from '../../i18n/prefs'
import { appStrings } from '../../i18n/app'
import { useProfile } from '../../i18n/profile'
import { Avatar } from './ProfileDialog'

export interface NavItem<T extends string> { value: T; label: string; Icon: LucideIcon; badge?: number }
export interface NavSection<T extends string> { title: string; items: NavItem<T>[] }

function ProfileButton({ onClick }: { onClick: () => void }) {
  const { lang } = usePrefs(), a = appStrings(lang), p = useProfile()
  return (
    <button data-testid="profile-btn" onClick={onClick} className="press focus-ring flex w-full items-center gap-2.5 rounded-xl px-2 py-2 text-left hover:bg-white/[0.05]">
      <Avatar name={p.name} />
      <span className="min-w-0 flex-1"><span className="block truncate text-[0.8125rem] font-medium text-white" title={p.name || undefined}>{p.name || a.profile}</span>
        <span className="block truncate text-[0.75rem] text-slate-400" title={p.role || undefined}>{p.name ? p.role || p.org || a.profile : a.profileAdd}</span></span>
    </button>)
}

/** Desktop navigation by sections. Below 1024px the header strip or the bottom bar take over. */
export function Sidebar<T extends string>({ sections, value, onChange, onHome, onZero, onProfile }: { sections: NavSection<T>[]; value: T; onChange: (v: T) => void; onHome: () => void; onZero: () => void; onProfile: () => void }) {
  const { t } = usePrefs()
  return (
    <aside data-testid="sidebar" className="no-print fixed inset-y-0 left-0 z-20 hidden w-60 flex-col border-r border-white/[0.06] bg-canvas lg:flex">
      <a href="#auditor" onClick={e => { e.preventDefault(); onHome() }} className="focus-ring mx-4 mt-3.5 flex items-center gap-2.5 rounded-lg">
        <span className="grid h-8 w-8 place-items-center rounded-[10px] bg-accent text-accent-ink shadow-[inset_0_1px_0_rgb(var(--white)/0.18)]"><Shield size={16} strokeWidth={2.2} aria-hidden /></span>
        <span className="text-[0.9375rem] font-semibold tracking-[-0.01em] text-white">MCP-Shield</span>
      </a>
      <nav aria-label={t.navLabel} className="scroll-thin mt-5 flex-1 space-y-5 overflow-y-auto px-3 pb-4">
        {sections.map(s => <div key={s.title}>
          <h2 className="px-2.5 pb-1.5 text-[0.75rem] font-medium text-slate-400">{s.title}</h2>
          <ul className="space-y-0.5">{s.items.map(({ value: v, label, Icon, badge }) => { const on = v === value; return (
            <li key={v}><a href={`#${v}`} aria-current={on ? 'page' : undefined} onClick={e => { e.preventDefault(); onChange(v) }}
              className={`press focus-ring flex h-9 items-center gap-2.5 rounded-[10px] px-2.5 text-[0.875rem] font-medium ${on ? 'bg-accent/[0.14] text-accent' : 'text-slate-300 hover:bg-white/[0.05] hover:text-white'}`}>
              <Icon size={17} strokeWidth={on ? 2.1 : 1.8} className="shrink-0" aria-hidden /><span className="truncate">{label}</span>
              {!!badge && <span className="ml-auto rounded-full bg-white/[0.08] px-1.5 text-[0.6875rem] font-semibold tabular-nums leading-5 text-slate-200">{badge > 99 ? '99+' : badge}</span>}
            </a></li>) })}</ul></div>)}
      </nav>
      <div className="border-t border-white/[0.06] p-3">
        <button onClick={onZero} className="press focus-ring mb-1 flex w-full items-center gap-2 rounded-xl px-2.5 py-2 text-left text-[0.75rem] font-medium text-emerald-200 hover:bg-emerald-400/[0.08]"><ShieldCheck size={15} className="shrink-0 text-emerald-400" aria-hidden />{t.badgeLong}</button>
        <ProfileButton onClick={onProfile} />
      </div>
    </aside>
  )
}

/** "More" tab of the phone: everything that does not fit in the bottom bar, with a line on what each one does. */
export function MoreView<T extends string>({ sections, onChange, onProfile }: { sections: NavSection<T>[]; onChange: (v: T) => void; onProfile: () => void }) {
  const { lang } = usePrefs(), a = appStrings(lang)
  return (
    <div data-testid="more-view" className="mx-auto max-w-xl space-y-5">
      <div><p className="kicker">{a.moreKicker}</p><h1 className="display mt-1.5 text-white">{a.moreTitle}</h1></div>
      <div className="card p-1.5"><ProfileButton onClick={onProfile} /></div>
      {sections.map(s => <section key={s.title}>
        <h2 className="px-1 pb-2 text-[0.8125rem] font-medium text-slate-400">{s.title}</h2>
        <ul className="card divide-y divide-white/[0.06] overflow-hidden">{s.items.map(({ value: v, label, Icon }) => (
          <li key={v}><a href={`#${v}`} onClick={e => { e.preventDefault(); onChange(v) }} className="press-soft focus-ring flex min-h-[3.75rem] items-center gap-3 px-4 py-2.5">
            <Icon size={19} strokeWidth={1.8} className="shrink-0 text-slate-300" aria-hidden /><span className="min-w-0 flex-1"><span className="block text-[0.9375rem] font-medium text-white">{label}</span><span className="block text-[0.8125rem] text-slate-400">{a.subs[v]}</span></span>
            <ChevronRight size={16} className="shrink-0 text-slate-400" aria-hidden /></a></li>))}</ul></section>)}
    </div>
  )
}
