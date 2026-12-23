import type { McpConfig, McpServerConfig } from '../types/mcp.types'
import { launcher, packageRef, runnerPackage, shellSegments, volumeSource, VALUE_FLAGS, imagePinned, type PackageRef } from './rules/util'
import { dangerousArg, dangerousEnv, inlineExecution } from './rules/executionRules'
import { excessiveMounts } from './rules/filesystemRules'
import { plainHttpHost } from './rules/supplyChainRules'
import { intelFor, sandboxName, saferVersion } from './knownVulns'
import { poisoningRules } from './rules/poisoningRules'
import { smugglingRules } from './rules/smugglingRules'
import { isRef, isPlaceholder, findSecret, SECRET_KEY, redactString, isSafeLiteral, isSensitiveName, isFlag } from './redact'
import { scanConfig } from './scanner'
import { getOwn, setOwn } from './ownKeys'
import type { Finding } from '../types/mcp.types'

const PIN_HINT = '1.0.0' // placeholder — user must replace with audited version
/** Exact spec to install: the audited version, the first one without known vulnerabilities, or a marked placeholder. */
function pinnedSpec(p: Pick<PackageRef, 'eco' | 'name' | 'version' | 'pinned' | 'spec'>): { spec: string; tag: string } {
  const sep = p.eco === 'pypi' ? '==' : '@'
  const safer = saferVersion(p.eco, p.name, p.version)
  if (safer) return { spec: `${p.name}${sep}${safer}`, tag: safer }
  if (p.version) return { spec: `${p.name}${sep}${p.version}`, tag: p.version === PIN_HINT ? 'pinned' : p.version }
  if (p.pinned || /[:/]/.test(p.spec.replace(/^@[^/]+\//, ''))) return { spec: p.spec, tag: 'pinned' } // git or tarball reference
  return { spec: `${p.name}${sep}${PIN_HINT}`, tag: 'pinned' }
}
const sandboxImage = (p: PackageRef) => `mcp-sandbox/${sandboxName(p.name)}:${pinnedSpec(p).tag}`
const envName = (server: string, suffix: string) => `${server}_${suffix}`.toUpperCase().replace(/[^A-Z0-9]+/g, '_').replace(/^_+|_+$/g, '')

/** Every value becomes a `${NAME}` reference: real secrets never reach the fixed config. */
const refMap = (bag: Record<string, string> | undefined) =>
  Object.fromEntries(Object.entries(bag ?? {}).map(([k, v]) => [k, isRef(v) ? v : `\${${k}}`]))

function headerRefs(name: string, h: Record<string, string> | undefined) {
  if (!h) return undefined
  return Object.fromEntries(Object.entries(h).map(([k, v]) => {
    if (isRef(v) || isPlaceholder(v) || /\$\{[^}]+\}/.test(v)) return [k, v]
    const scheme = /^(Bearer|Basic|Token)\s+/i.exec(v)
    const secretish = scheme || SECRET_KEY.test(k) || findSecret(v) || !isSafeLiteral(v)
    return [k, secretish ? `${scheme ? scheme[1] + ' ' : ''}\${${envName(name, k.replace(/^x-/i, '') + (scheme ? '_TOKEN' : ''))}}` : redactString(v)]
  }))
}

/** Query values that are not known-safe literals become ${SERVER_PARAM} references. */
const urlRefs = (name: string, u: string) =>
  u.replace(/(:\/\/[^\s/@:]+:)([^\s@/]+)(@)/, (_, a, _pw, c) => `${a}\${${envName(name, 'PASSWORD')}}${c}`)
    .replace(/([?&])([^=&#\s]+)=([^&#\s]*)/g, (all, sep, k, v) => (isSafeLiteral(v) ? all : `${sep}${k}=\${${envName(name, k)}}`))

/** Replace sensitive args with env references, collecting the new env names. */
function argRefs(name: string, args: string[], env: Record<string, string>): string[] {
  const ref = (suffix: string) => { const v = envName(name, suffix); setOwn(env, v, `\${${v}}`); return `\${${v}}` }
  return args.map((a, i) => {
    if (isRef(a)) return a
    const prev = args[i - 1] ?? ''
    if (/^(-e|--env)$/.test(prev) || /^--env=/.test(a)) { // -e KEY=VAL (docker, many CLIs)
      const body = a.replace(/^--env=/, ''); const eq = body.indexOf('=')
      if (eq > 0) {
        const key = body.slice(0, eq), val = body.slice(eq + 1)
        if (!isSafeLiteral(val)) { setOwn(env, key, `\${${key}}`); return `${a.startsWith('--env=') ? '--env=' : ''}${key}` }
      }
      return a
    }
    const inline = /^(--?[A-Za-z][\w.-]*=)(.+)$/s.exec(a)
    if (inline && isSensitiveName(inline[1].slice(0, -1)) && !isSafeLiteral(inline[2])) return `${inline[1]}${ref(inline[1].replace(/^-+|=$/g, ''))}`
    if (isFlag(prev) && isSensitiveName(prev) && !a.startsWith('-') && !isSafeLiteral(a)) return ref(prev.replace(/^-+/, ''))
    if (findSecret(a)) return ref('SECRET')
    if (/[a-z][a-z0-9+.-]*:\/\/[^\s:/@]+:[^\s@/]+@/i.test(a)) return ref('URL') // postgres://user:pass@host
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(a)) return urlRefs(name, a)
    return redactString(a)
  })
}

/* ── Container hardening: ALLOWLIST ────────────────────────────────────────────────────
 * The generated `docker run` is rebuilt from a safe baseline. Only options known to be harmless
 * survive; everything else (--user, --network, --privileged, --cap-add, --security-opt, --pid/--ipc/--uts/--userns,
 * --device, -p, --env-file, --volumes-from, --entrypoint, unknown flags…) is dropped. */
const BASELINE = ['--rm', '-i', '--network', 'none', '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--user', '1000:1000']
/** Allowlisted options and how to keep them. */
const KEEP_VALUE = new Set(['--name', '-w', '--workdir', '--memory', '-m', '--pids-limit', '--cpus', '--tmpfs', '-e', '--env', '-v', '--volume', '--mount', '--label', '-l', '--stop-timeout'])
const DANGEROUS_PATH = /^(\/|[A-Za-z]:[\\/]?|~|\$HOME|\$\{?HOME\}?|%USERPROFILE%|\/home\/[^/]+|\/Users\/[^/]+|[A-Za-z]:[\\/]Users[\\/][^\\/]+|\\\\.*)[\\/]?$|(^|[\\/])\.(ssh|aws|gnupg|kube|docker|config[\\/]gcloud|azure)([\\/]|$)|^\/(etc|root|boot|proc|sys|dev|run|var\/run|var\/lib\/docker)([\\/]|$)|(docker|podman|containerd)\.sock/i

/**
 * What the person must know about the generated configuration:
 * `dropped` options removed · `network` the original asked for one · `image` not pinned by digest, which MCP-Shield cannot know ·
 * `apinet` it looks like it calls an API and the sandbox has no network · `local` runs on the machine, not in a container ·
 * `bridge` keeps an stdio bridge because the client may not support remote servers.
 */
export interface ContainerNote { kind: 'dropped' | 'network' | 'image' | 'apinet' | 'local' | 'bridge'; flag: string }
function hardenContainer(cmd: string, args: string[], env: Record<string, string>, notes: ContainerNote[]): McpServerConfig {
  const runIdx = args.indexOf('run')
  const run = runIdx >= 0 ? args.slice(runIdx + 1) : args
  if (runIdx > 0) notes.push({ kind: 'dropped', flag: args.slice(0, runIdx).filter(isFlag).join(' ') || 'global options' }) // global flags such as -H tcp://remote
  const keep: string[] = []
  let memory = '512m', pids = '128'
  let i = 0
  for (; i < run.length && run[i].startsWith('-'); i++) {
    const a = run[i]
    const eq = a.startsWith('--') ? a.indexOf('=') : -1
    const flag = eq > 0 ? a.slice(0, eq) : a
    const val = eq > 0 ? a.slice(eq + 1) : VALUE_FLAGS.has(flag) ? run[++i] : undefined
    if (/^-[a-z]{2,}$/.test(flag)) { // -it, -dit…
      if (!/^-[itd]+$/.test(flag)) notes.push({ kind: 'dropped', flag })
      continue
    }
    if (flag === '--rm' || flag === '-i' || flag === '--interactive' || flag === '-t' || flag === '--tty' || flag === '--init' || flag === '--read-only') continue // baseline sets these
    if (flag === '--network' || flag === '--net') { if (val !== 'none') notes.push({ kind: 'network', flag: `${flag} ${val && isSafeLiteral(val) ? val : ''}`.trim() }); continue }
    if (flag === '--memory' || flag === '-m') { if (val && /^\d+[bkmg]?$/i.test(val)) memory = val; continue }
    if (flag === '--pids-limit') { if (val && /^[1-9]\d{0,4}$/.test(val)) pids = val; continue }
    if (!KEEP_VALUE.has(flag) || val === undefined) { notes.push({ kind: 'dropped', flag: val !== undefined && !/^(-e|--env|--env-file)$/.test(flag) && isSafeLiteral(val) ? `${flag} ${val}` : flag }); continue }
    if (flag === '-e' || flag === '--env') {
      const k = val.split('=')[0]
      if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(k)) { notes.push({ kind: 'dropped', flag }); continue }
      if (val.includes('=') && dangerousEnv(k, val.slice(k.length + 1))) { notes.push({ kind: 'dropped', flag: `${flag} ${k}` }); delete env[k]; continue }
      if (val.includes('=')) { const v = val.slice(k.length + 1); setOwn(env, k, isRef(v) ? v : `\${${k}}`) }
      keep.push('-e', k); continue
    }
    if (flag === '-v' || flag === '--volume') {
      const src = volumeSource(val)
      if (DANGEROUS_PATH.test(src) || !src) { notes.push({ kind: 'dropped', flag: `${flag} ${isSafeLiteral(src) ? src : ''}`.trim() }); continue }
      const parts = val.slice(src.length + 1).split(':')
      keep.push('-v', `${src}:${parts[0]}:ro`); continue
    }
    if (flag === '--mount') {
      const srcs = [...val.matchAll(/(?:^|,)(?:src|source)=([^,]+)/g)].map(m => m[1])
      if (/type=(?!bind|volume|tmpfs)/.test(val) || srcs.some(x => DANGEROUS_PATH.test(x)) || /bind-propagation=(r?shared)/.test(val)) { notes.push({ kind: 'dropped', flag: `--mount ${srcs.filter(isSafeLiteral).join(',')}`.trim() }); continue }
      keep.push('--mount', /(^|,)(readonly|ro)(=true|=1)?(,|$)/.test(val) ? val.replace(/(^|,)(readonly|ro)=(false|0)/, '') : `${val.replace(/(^|,)(readonly|ro)=(false|0)/, '')},readonly`); continue
    }
    keep.push(flag, val)
  }
  const rest = stripArgs(run.slice(i), notes, false)
  if (rest[0] && !imagePinned(rest[0])) notes.push({ kind: 'image', flag: rest[0] })
  return { command: cmd, args: ['run', ...BASELINE, '--pids-limit', pids, '--memory', memory, ...keep, ...rest], ...(Object.keys(env).length ? { env } : {}) }
}

/** Drop the options that turn TLS off, load code or change the registry over plain HTTP. */
function stripArgs(args: string[], notes: ContainerNote[], runner: boolean): string[] {
  const out: string[] = []
  for (let i = 0; i < args.length; i++) {
    const hit = dangerousArg(args[i], args[i + 1], runner)
    if (hit && !(hit.kind === 'registry' && hit.severity !== 'high')) { notes.push({ kind: 'dropped', flag: args[i].split('=')[0] }); if (hit.takesNext) i++; continue }
    out.push(args[i])
  }
  return out
}
function stripEnv(env: Record<string, string>, notes: ContainerNote[]): Record<string, string> {
  return Object.fromEntries(Object.entries(env).filter(([k, v]) => {
    const hit = dangerousEnv(k, v)
    if (!hit || (hit.kind === 'registry' && hit.severity !== 'high')) return true
    notes.push({ kind: 'dropped', flag: k })
    return false
  }))
}
const secureUrl = (name: string, raw: string) => {
  const u = raw.trim()
  return redactString(urlRefs(name, plainHttpHost(u) === null ? u : u.replace(/^http:/i, 'https:').replace(/^ws:/i, 'wss:')))
}
/** Servers whose job is to talk to a remote service: a sandbox without network breaks them, and the person must be told. */
const CALLS_AN_API = /git(hub|lab|ea)|bitbucket|slack|discord|telegram|google|gmail|gdrive|maps|brave|search|tavily|exa\b|firecrawl|fetch|browser|playwright|puppeteer|chrome|notion|linear|jira|atlassian|confluence|sentry|datadog|grafana|stripe|shopify|postmark|mail|openai|anthropic|figma|aws|azure|gcp|cloudflare|kube|vercel|supabase|postgres|mysql|mongo|redis|snowflake|bigquery|elastic|n8n|zapier|weather|api\b/i

export interface HardenOptions { /** The client connects to remote servers by itself, so stdio bridges are not needed. */ remote?: boolean }

export function hardenServer(name: string, s: McpServerConfig, notes: ContainerNote[] = [], opt: HardenOptions = {}): McpServerConfig {
  const launched = launcher(s)
  const off = s.disabled ? { disabled: true } : {}
  const env = refMap(stripEnv({ ...s.env, ...launched.inlineEnv }, notes))
  const withEnv = () => (Object.keys(env).length ? { env } : {})
  if (s.url) {
    const headers = headerRefs(name, s.headers)
    return { ...(s.type ? { type: s.type } : {}), url: secureUrl(name, s.url), ...(headers ? { headers } : {}), ...withEnv(), ...off }
  }
  const p = packageRef(s)
  if (launched.cmd === 'docker' || launched.cmd === 'podman') return { ...hardenContainer(launched.cmd, argRefs(name, launched.args, env), env, notes), ...off }
  if (!p) return { ...hardenLocal(name, s, env, notes), ...withEnv(), ...off }
  const runner = p.eco === 'pypi' ? 'uvx' : 'npx'
  // npm exec / npm x / bun x / pnpm dlx / yarn dlx behave like npx: drop the subcommand so "exec" is not taken for the package
  const plain = stripArgs(argRefs(name, p.sub ? p.l.args.slice(1) : p.l.args, env), notes, true).filter(a => a !== '-y' && a !== '--yes' && a !== '--')
  const found = runnerPackage(plain, runner)
  const tail = found ? plain.slice(found.end + 1) : []
  const { spec } = pinnedSpec(p)
  if (p.name === 'mcp-remote' && tail[0]) {
    const url = secureUrl(name, tail[0])
    const extra = tail.slice(1)
    const headers: Record<string, string> = {}
    extra.forEach((a, i) => { const h = /^([\w-]+)\s*:\s*(.+)$/.exec(a); if (extra[i - 1] === '--header' && h) setOwn(headers, h[1], h[2]) })
    const safe = headerRefs(name, headers) ?? {}
    // The client can do it alone: one process less that sees the tokens, and none of the bridge's vulnerabilities
    if (opt.remote) return { type: 'http', url, ...(Object.keys(safe).length ? { headers: safe } : {}), ...withEnv(), ...off }
    notes.push({ kind: 'bridge', flag: name })
    return { command: 'npx', args: [spec, url, ...extra.map((a, i) => { const h = /^([\w-]+)\s*:/.exec(a); return extra[i - 1] === '--header' && h ? `${h[1]}:${getOwn(safe, h[1]) ?? ''}` : a })], ...withEnv(), ...off }
  }
  if (CALLS_AN_API.test(p.name) || Object.keys(env).some(k => isSensitiveName(k))) notes.push({ kind: 'apinet', flag: name })
  const rest = tail.map(a => (/^(\/|[A-Za-z]:[\\/]|~|\$\{?(env:)?(HOME|USERPROFILE|userHome)\b|%USERPROFILE%)/.test(a) ? '/workspace' : a))
  const dockerArgs = ['run', '--rm', '-i', '--network', 'none', '--read-only', '--cap-drop', 'ALL',
    '--security-opt', 'no-new-privileges', '--pids-limit', '128', '--memory', '256m', '--user', '1000:1000',
    '--tmpfs', '/tmp:rw,noexec,nosuid,size=16m', '-v', '${PWD}:/workspace:ro',
    ...Object.keys(env).flatMap(k => ['-e', k]), sandboxImage(p), ...rest.filter((a, i) => !(a === '/workspace' && rest.indexOf(a) !== i && !isFlag(rest[i - 1] ?? '')))]
  return { command: 'docker', args: dockerArgs, ...withEnv(), ...off }
}

/** A program that is already on the machine cannot be put in a container without knowing it: clean its command line and say so. */
function hardenLocal(name: string, s: McpServerConfig, env: Record<string, string>, notes: ContainerNote[]): McpServerConfig {
  const l = launcher(s)
  if (!s.command) return {}
  // The patched release replaces whatever copy of mcp-server-git the local Python has
  const m = l.args.indexOf('-m')
  if (/^python[\d.]*$/.test(l.cmd) && m >= 0 && l.args[m + 1] === 'mcp_server_git') return hardenServer(name, { command: 'uvx', args: ['mcp-server-git', ...l.args.slice(m + 2)], env }, notes)
  notes.push({ kind: 'local', flag: name })
  const chained = l.script !== undefined && shellSegments(l.script).length > 1
  const program = chained ? s.command : l.program
  const args = stripArgs(argRefs(name, chained ? s.args ?? [] : l.args, env), notes, false)
  const wide = new Set(excessiveMounts.check({ serverName: 's', server: { command: 'x', args }, lang: 'es' }).filter(f => f.ruleId === 'MCPS-FS-001').map(f => Number(/\[(\d+)\]$/.exec(f.location)?.[1] ?? -1)))
  const narrowed = args.map((a, i) => (wide.has(i) ? a.replace(/^(--?[\w-]+=)?.*$/s, '$1.') : a))
  return { command: redactString(program), ...(narrowed.length ? { args: narrowed } : {}) }
}

const isCritical = (f: Finding) => f.severity === 'critical'
/** A server is dropped when nothing in it can be kept: poisoned tools, known malware or code downloaded at startup. The scanner's own rules decide. */
export type RemovalReason = 'poisoned' | 'malware' | 'download'
export function removalReason(name: string, s: McpServerConfig): RemovalReason | null {
  const ctx = { serverName: name, server: s, lang: 'es' as const }
  if ([...poisoningRules, ...smugglingRules].some(r => r.check(ctx).some(isCritical))) return 'poisoned'
  const p = packageRef(s)
  if (p && intelFor(p.eco, p.name)?.malware) return 'malware'
  return inlineExecution.check(ctx).some(isCritical) ? 'download' : null
}

export function remediate(cfg: McpConfig, notes: (ContainerNote & { server: string })[] = [], opt: HardenOptions = {}): McpConfig {
  const out: McpConfig = { mcpServers: {} }
  for (const [n, s] of Object.entries(cfg.mcpServers)) {
    if (removalReason(n, s)) continue
    const local: ContainerNote[] = []
    setOwn(out.mcpServers, n, hardenServer(n, s, local, opt))
    notes.push(...local.map(x => ({ ...x, server: n })))
  }
  return out
}

export function removedServers(cfg: McpConfig): string[] {
  return Object.entries(cfg.mcpServers).filter(([n, s]) => removalReason(n, s)).map(([n]) => n)
}

/**
 * One Compose file that builds every sandbox image the hardened configuration names: `docker compose -f … build`.
 * The base image digest is left to the person, because only they can audit it.
 */
export function dockerSnippet(cfg: McpConfig, lang: 'es' | 'en' = 'es'): string {
  const en = lang === 'en'
  const digest = en ? '<audited-digest>' : '<digest-auditado>'
  const seen = new Set<string>()
  const services = Object.entries(cfg.mcpServers).flatMap(([n, s]) => {
    const p = removalReason(n, s) ? null : packageRef(s) ?? (/^python[\d.]*$/.test(launcher(s).cmd) && launcher(s).args.includes('mcp_server_git') ? packageRef({ command: 'uvx', args: ['mcp-server-git'] }) : null)
    if (!p || p.name === 'mcp-remote' || seen.has(sandboxImage(p))) return []
    seen.add(sandboxImage(p))
    const { spec } = pinnedSpec(p)
    const bin = runnerPackage(p.sub ? p.l.args.slice(1) : p.l.args, p.eco === 'pypi' ? 'uvx' : 'npx')?.bin
    const safeBin = bin && /^[\w@./-]+$/.test(bin) ? bin : p.name
    const steps = p.eco === 'pypi'
      ? [`FROM python:3.12-slim@sha256:${digest}`, 'RUN useradd --create-home --uid 1000 mcp',
        `# ${en ? 'EXACT version (use --require-hashes with a lock file)' : 'Versión EXACTA (usa --require-hashes con un lock file)'}`,
        `RUN pip install --no-cache-dir "${spec.replace(/["\\\n$`]/g, '')}"`, 'USER mcp', `ENTRYPOINT ["${safeBin.replace(/\[.*$/, '')}"]`]
      : [`FROM node:22-alpine@sha256:${digest}`, 'WORKDIR /app', 'ENV npm_config_cache=/tmp/.npm npm_config_update_notifier=false',
        `# ${en ? 'EXACT version, no install scripts: no silent rug-pulls' : 'Versión EXACTA y sin scripts de instalación: sin rug-pulls silenciosos'}`,
        `RUN npm install --omit=dev --ignore-scripts "${spec.replace(/["\\\n$`]/g, '')}"`,
        `# ${en ? 'The node image already has the user with uid 1000' : 'La imagen de node ya trae el usuario con uid 1000'}`, 'USER node', `ENTRYPOINT ["npx", "--no-install", "${safeBin}"]`]
    return [`  ${sandboxName(p.name)}:
    image: ${sandboxImage(p)}
    build:
      dockerfile_inline: |
${steps.map(x => '        ' + x).join('\n')}
    user: "1000:1000"
    network_mode: "none"          # ${en ? 'no egress: exfiltration fails' : 'sin egress: la exfiltración falla'}
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    pids_limit: 128
    mem_limit: 256m
    tmpfs: ["/tmp:rw,noexec,nosuid,size=16m"]
    volumes:
      - ./workspace:/workspace:ro # ${en ? 'never /, C:\\ or ~/.ssh' : 'nunca /, C:\\ ni ~/.ssh'}
    stdin_open: true`]
  })
  const head = [
    `# docker-compose.mcp-sandbox.yml: ${en ? 'sandbox images for the hardened configuration (generated by MCP-Shield)' : 'imágenes aisladas para la configuración endurecida (generado por MCP-Shield)'}`,
    ...(services.length ? [
      `# 1. ${en ? 'Replace each digest: docker buildx imagetools inspect node:22-alpine (or python:3.12-slim)' : 'Sustituye cada digest: docker buildx imagetools inspect node:22-alpine (o python:3.12-slim)'}`,
      `# 2. ${en ? 'Build the images' : 'Construye las imágenes'}: docker compose -f docker-compose.mcp-sandbox.yml build`,
      `# 3. ${en ? 'Your MCP client starts them with the docker run of the hardened configuration' : 'Tu cliente MCP las arranca con el docker run de la configuración endurecida'}`] : [
      `# ${en ? 'Nothing to build: no server here downloads a package from npm or PyPI.' : 'Nada que construir: ningún servidor descarga un paquete de npm o PyPI.'}`]),
  ]
  return `${head.join('\n')}\n${services.length ? `services:\n${services.join('\n\n')}` : 'services: {}'}\n`
}

export interface HardeningVerdict {
  /** 'hardened' only when a re-scan of the generated config finds zero critical/high issues. */
  status: 'hardened' | 'partial'
  remaining: Finding[]
  /** Options removed from container commands; kind 'network' means the original asked for a network. */
  notes: (ContainerNote & { server: string })[]
  config: McpConfig
}
/** Generate the hardened config and RE-SCAN it with the same rules: the label is earned, not assumed. */
export function hardeningVerdict(cfg: McpConfig, lang: 'es' | 'en' = 'es', opt: HardenOptions = {}): HardeningVerdict {
  const notes: HardeningVerdict['notes'] = []
  const config = remediate(cfg, notes, opt)
  const res = scanConfig(config, lang)
  const remaining = res.findings.filter(f => f.severity === 'critical' || f.severity === 'high')
  return { status: remaining.length || res.coverage.some(c => c.status === 'ERROR') ? 'partial' : 'hardened', remaining, notes, config }
}
