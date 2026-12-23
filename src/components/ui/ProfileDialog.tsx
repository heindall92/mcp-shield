import { useEffect, useRef, useState } from 'react'
import { usePrefs } from '../../i18n/prefs'
import { appStrings } from '../../i18n/app'
import { cleanField, EMPTY_PROFILE, initials, saveProfile, useProfile, type Profile } from '../../i18n/profile'
import { useToast } from './toast'
import { UserRound } from 'lucide-react'

export function Avatar({ name, className = 'h-8 w-8' }: { name: string; className?: string }) {
  const i = initials(name)
  return <span aria-hidden className={`grid shrink-0 place-items-center rounded-full bg-accent/[0.15] text-[0.75rem] font-semibold text-accent ${className}`}>{i || <UserRound size={15} strokeWidth={1.8} />}</span>
}

export function ProfileDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { lang, t } = usePrefs(), a = appStrings(lang), toast = useToast()
  const saved = useProfile()
  const ref = useRef<HTMLDialogElement>(null)
  const [p, setP] = useState<Profile>(saved)
  const [was, setWas] = useState(open)
  if (open !== was) { setWas(open); if (open) setP(saved) }
  useEffect(() => { const d = ref.current; if (!d) return; if (open && !d.open) { d.showModal(); d.querySelector('input')?.focus() } if (!open && d.open) d.close() }, [open])
  const field = (k: keyof Profile, label: string, auto: string) => (
    <label className="block text-[0.8125rem] text-slate-300">{label}
      <input data-testid={`profile-${k}`} value={p[k]} maxLength={80} autoComplete={auto} onChange={e => setP({ ...p, [k]: cleanField(e.target.value) })} className="focus-ring mt-1 h-11 w-full rounded-xl border border-white/[0.1] bg-white/[0.03] px-3 text-[1rem] text-white sm:h-10 sm:text-[0.875rem]" /></label>)
  return (
    <dialog ref={ref} onClose={onClose} onClick={e => e.target === ref.current && onClose()} aria-labelledby="pf-title"
      className="modal m-auto w-[min(92vw,26rem)] rounded-[20px] border border-white/[0.08] bg-elevated p-0 text-slate-200 shadow-[0_30px_80px_-20px_rgb(var(--black)/0.6)] backdrop:bg-black/50 backdrop:backdrop-blur-sm">
      <form className="space-y-4 p-6" onSubmit={e => { e.preventDefault(); saveProfile(p); toast(a.saved); onClose() }}>
        <div className="flex items-center gap-3"><Avatar name={p.name} className="h-10 w-10" /><h2 id="pf-title" className="text-[1.0625rem] font-semibold text-white">{a.profileTitle}</h2></div>
        <p className="text-[0.8125rem] leading-relaxed text-slate-300">{a.profileBody}</p>
        {field('name', a.pName, 'name')}{field('role', a.pRole, 'organization-title')}{field('org', a.pOrg, 'organization')}
        <div className="flex flex-wrap justify-end gap-2 pt-1">
          {(saved.name || saved.role || saved.org) && <button type="button" onClick={() => { saveProfile(EMPTY_PROFILE); setP(EMPTY_PROFILE); onClose() }} className="btn-ghost focus-ring mr-auto text-[0.8125rem]">{a.clear}</button>}
          <button type="button" onClick={onClose} className="btn-ghost focus-ring text-[0.8125rem]">{t.cancel}</button>
          <button type="submit" data-testid="profile-save" className="btn-primary focus-ring text-[0.8125rem]">{a.save}</button>
        </div>
      </form>
    </dialog>
  )
}
