/*
 * Adapted from Pin UI "Dynamic Drop Zone" (MIT) · https://www.pinui.xyz
 * Kept: the dashed rings that fall into a tunnel and lean towards the pointer, and the drawn check.
 * Changed: CSS transitions instead of the `motion` dependency, this app's tokens, a real file picker, no demo file
 * and no simulated upload: files are read in memory, so there is no progress to show.
 */
import { useEffect, useRef, useState, type CSSProperties, type DragEvent, type ReactNode } from 'react'
import { Paperclip, ArrowDown, Check } from 'lucide-react'
import './dropzone.css'

const RINGS = 8
/** Share of the zone each ring loses when it falls into the tunnel; the inner ones bunch up. */
const DEPTH = [0.14, 0.33, 0.5, 0.63, 0.73, 0.8, 0.85, 0.88]
const hasFiles = (e: DragEvent) => [...e.dataTransfer.types].includes('Files')

export function DropZone({ onFiles, accept, multiple = false, title, hint, active, done, inputTestId, children }: {
  onFiles: (files: File[]) => void; accept: string; multiple?: boolean; title: string; hint: string; active: string; done: string; inputTestId?: string; children?: ReactNode
}) {
  const [phase, setPhase] = useState<'idle' | 'over' | 'done'>('idle')
  const zone = useRef<HTMLButtonElement>(null), input = useRef<HTMLInputElement>(null), depth = useRef(0), timer = useRef<number | undefined>(undefined)
  useEffect(() => () => window.clearTimeout(timer.current), [])
  const take = (list: FileList | null) => {
    const files = Array.from(list ?? [])
    if (!files.length) { setPhase('idle'); return }
    setPhase('done'); window.clearTimeout(timer.current); timer.current = window.setTimeout(() => setPhase('idle'), 1400)
    onFiles(multiple ? files : files.slice(0, 1))
  }
  const lean = (e: DragEvent) => {
    const r = zone.current?.getBoundingClientRect(); if (!r) return
    zone.current?.style.setProperty('--dz-x', String(Math.max(-1, Math.min(1, ((e.clientX - r.left) / r.width) * 2 - 1))))
    zone.current?.style.setProperty('--dz-y', String(Math.max(-1, Math.min(1, ((e.clientY - r.top) / r.height) * 2 - 1))))
  }
  return (
    <div className="dz" data-phase={phase}
      onDragEnter={e => { if (!hasFiles(e)) return; e.preventDefault(); depth.current++; setPhase('over') }}
      onDragOver={e => { if (!hasFiles(e)) return; e.preventDefault(); e.dataTransfer.dropEffect = 'copy'; lean(e) }}
      onDragLeave={() => { depth.current = Math.max(0, depth.current - 1); if (!depth.current) setPhase('idle') }}
      onDrop={e => { e.preventDefault(); e.stopPropagation(); depth.current = 0; take(e.dataTransfer.files) }}>
      <button ref={zone} type="button" data-testid="dropzone" onClick={() => input.current?.click()} className="dz-zone focus-ring">
        <span aria-hidden className="dz-rings">{DEPTH.map((d, i) => <span key={i} className="dz-ring" style={{ '--i': i, '--d': d, '--lean': (i + 1) / RINGS } as CSSProperties} />)}</span>
        <span className="dz-label" role="status">
          <span aria-hidden className="dz-icon">{phase === 'done' ? <Check size={20} strokeWidth={2.4} className="dz-check" /> : phase === 'over' ? <ArrowDown size={20} /> : <Paperclip size={19} strokeWidth={1.8} />}</span>
          <span className="dz-title">{phase === 'done' ? done : phase === 'over' ? active : title}</span>
          <span className="dz-hint">{phase === 'idle' ? hint : '\u00a0'}</span>
        </span>
      </button>
      <input ref={input} data-testid={inputTestId} type="file" accept={accept} multiple={multiple} className="hidden" tabIndex={-1} aria-hidden onChange={e => { take(e.target.files); e.target.value = '' }} />
      {children}
    </div>
  )
}
