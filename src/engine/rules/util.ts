import type { Finding, McpServerConfig, RuleCategory, Severity } from '../../types/mcp.types'
import { setOwn } from '../ownKeys'
let n = 0
export const mk = (f: Omit<Finding, 'id'>): Finding => ({ id: `F-${++n}`, ...f })
export const sev = (s: Severity) => s
export type { RuleCategory }

const RUNNERS = new Set(['npx', 'bunx', 'pnpx', 'uvx'])
/** Commands that may appear glued to their arguments in a single string, or behind a wrapper. */
const KNOWN_COMMANDS = new Set([...RUNNERS, 'npm', 'pnpm', 'yarn', 'bun', 'uv', 'pipx', 'deno', 'docker', 'podman', 'node', 'python', 'python3', 'sh', 'bash', 'zsh', 'dash', 'ksh', 'fish', 'cmd', 'powershell', 'pwsh', 'env', 'sudo', 'wsl'])
const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ash', 'ksh', 'fish'])
/** Wrappers that run the rest of their argv, with the options that take a value. */
const WRAPPERS: Record<string, string[]> = {
  sudo: ['-u', '--user', '-g', '--group', '-h', '--host', '-p', '--prompt', '-C', '-T', '-D', '-R'], doas: ['-u', '-C'], nohup: [], nice: ['-n'],
  stdbuf: ['-i', '-o', '-e'], setsid: [], command: [], exec: ['-a'], 'xvfb-run': ['-s', '-n', '-e', '-f'], timeout: ['-s', '--signal', '-k', '--kill-after'], time: [], 'dotenv': ['-e'], 'cross-env': [],
}
const ASSIGN = /^[A-Za-z_][A-Za-z0-9_]*=/

/** Lower-cased program name without directory or Windows extension. */
export const programName = (c: string) => (c.trim().split(/[\\/]/).pop() ?? '').toLowerCase().replace(/\.(cmd|exe|bat|ps1)$/, '')

/** Split a command line into words, honouring single and double quotes (no expansion). Backslashes stay: Windows paths use them. */
export function splitWords(line: string): string[] {
  const out: string[] = []
  let cur = '', has = false, q = ''
  for (const c of line) {
    if (q) { if (c === q) q = ''; else cur += c; continue }
    if (c === '"' || c === "'") { q = c; has = true; continue }
    if (/\s/.test(c)) { if (has || cur) out.push(cur); cur = ''; has = false; continue }
    cur += c
  }
  if (has || cur) out.push(cur)
  return out
}

/** Split a shell script into its simple commands at `&&`, `||`, `;`, `|`, `&` and newlines outside quotes. */
export function shellSegments(script: string): string[] {
  const out: string[] = []
  let cur = '', q = ''
  for (const c of script) {
    if (q) { cur += c; if (c === q) q = ''; continue }
    if (c === '"' || c === "'") { q = c; cur += c; continue }
    if (c === '&' || c === '|' || c === ';' || c === '\n') { out.push(cur); cur = ''; continue }
    cur += c
  }
  out.push(cur)
  return out.map(x => x.trim()).filter(Boolean)
}

export interface Launched {
  /** Program that really runs, lower-cased and without path or extension. `uv tool run` and `pipx run` are reported as `uvx`. */
  cmd: string
  /** The same program as written, with its path. */
  program: string
  args: string[]
  /** Arguments skipped before `args[0]` when they map one to one to the original argv. */
  offset: number
  /** Original argv index of each effective argument; -1 when it was inside `command`. */
  at: number[]
  /** Inline script when the server is started through `sh -c`, `cmd /c` or PowerShell `-Command`. */
  script?: string
  /** Variables set on the command line (`env A=1 …`, `A=1 npx …`). */
  inlineEnv: Record<string, string>
}

/**
 * Effective launcher. A client runs whatever ends up in the process, so the rules must read through the wrappers:
 * `cmd /c npx …`, `wsl …`, `env A=1 npx …`, `sudo npx …`, `sh -c "npx …"`, the whole command in one string,
 * `uv tool run`, `pipx run`… are all analysed like the plain `npx -y pkg` or `uvx pkg` they are.
 */
export function launcher(s: McpServerConfig): Launched {
  type Tok = { v: string; at: number }
  const command = (s.command ?? '').trim()
  const words = splitWords(command)
  // "npx -y pkg /" as one string: only split when the first word is a known program, so `C:\Program Files\x.exe` stays whole
  const glued = words.length > 1 && KNOWN_COMMANDS.has(programName(words[0]))
  let toks: Tok[] = [...(glued ? words : [command]).map(v => ({ v, at: -1 })), ...(s.args ?? []).map((v, at) => ({ v, at }))]
  const inlineEnv: Record<string, string> = {}
  let script: string | undefined
  const takeEnv = () => {
    while (toks.length && ASSIGN.test(toks[0].v)) { const eq = toks[0].v.indexOf('='); setOwn(inlineEnv, toks[0].v.slice(0, eq), toks[0].v.slice(eq + 1)); toks = toks.slice(1) }
  }
  const skipOptions = (valued: string[]) => {
    while (toks.length && toks[0].v.startsWith('-')) { const f = toks[0].v; toks = toks.slice(!f.includes('=') && valued.includes(f) ? 2 : 1); if (f === '--') break }
  }
  const fromScript = (text: string, at: number) => {
    script = text
    const segs = shellSegments(text)
    const runs = (seg: string) => { const w = splitWords(seg).filter(x => !ASSIGN.test(x)); const c = programName(w[0] ?? ''); return RUNNERS.has(c) || c === 'docker' || c === 'podman' || c === 'npm' || c === 'pnpm' || c === 'yarn' || c === 'uv' || c === 'pipx' || c in WRAPPERS || c === 'env' }
    toks = splitWords(segs.find(runs) ?? segs[segs.length - 1] ?? '').map(v => ({ v, at }))
  }
  takeEnv()
  for (let guard = 0; guard < 8 && toks.length; guard++) {
    const c = programName(toks[0].v)
    if (c === 'cmd' || c === 'powershell' || c === 'pwsh') {
      let i = 1
      while (i < toks.length && /^[/-]/.test(toks[i].v) && !/^[/-](c|k|command)$/i.test(toks[i].v)) i += /^-(executionpolicy|ep|ex|windowstyle|w|version|inputformat|outputformat)$/i.test(toks[i].v) ? 2 : 1
      if (!/^[/-](c|k|command)$/i.test(toks[i]?.v ?? '')) break
      const rest = toks.slice(i + 1)
      if (!rest.length) break
      const joined = rest.map(t => t.v).join(' ')
      if (rest.length === 1 || /[;|&]/.test(joined)) fromScript(joined, rest[0].at)
      else toks = rest
    } else if (SHELLS.has(c)) {
      const i = toks.findIndex((t, k) => k > 0 && /^-[a-z]*c[a-z]*$/.test(t.v))
      if (i < 0 || toks[i + 1] === undefined || toks.slice(1, i).some(t => !t.v.startsWith('-'))) break
      fromScript(toks[i + 1].v, toks[i + 1].at)
    } else if (c === 'wsl') {
      toks = toks.slice(1)
      skipOptions(['-d', '--distribution', '-u', '--user', '--cd'])
    } else if (c === 'env') {
      toks = toks.slice(1)
      if (/^(-S|--split-string)$/.test(toks[0]?.v ?? '') && toks[1]) toks = [...splitWords(toks[1].v).map(v => ({ v, at: toks[1].at })), ...toks.slice(2)]
      skipOptions(['-u', '--unset', '-C', '--chdir'])
    } else if (Object.prototype.hasOwnProperty.call(WRAPPERS, c) && toks.length > 1) {
      toks = toks.slice(1)
      skipOptions(WRAPPERS[c])
      if (c === 'timeout') toks = toks.slice(1)
    } else break
    takeEnv()
  }
  const program = toks[0]?.v ?? ''
  let cmd = programName(program)
  let rest = toks.slice(1)
  if (cmd === 'uv' && rest[0]?.v === 'tool' && rest[1]?.v === 'run') { cmd = 'uvx'; rest = rest.slice(2) }
  else if (cmd === 'pipx' && rest[0]?.v === 'run') { cmd = 'uvx'; rest = rest.slice(1).map(t => ({ ...t, v: t.v.replace(/^--spec(?==|$)/, '--from') })) }
  else if (cmd === 'uv' && rest[0]?.v === 'run') {
    // `uv run --with pkg entry`: the package that gets downloaded is the --with one, not the entry point
    const w = rest.findIndex(t => /^--with(=|$)/.test(t.v))
    if (w > 0) { cmd = 'uvx'; rest = rest.slice(1).map((t, i) => (i === w - 1 ? { ...t, v: t.v.replace(/^--with/, '--from') } : t)) }
  } else if (cmd === 'deno' && rest[0]?.v === 'run') {
    // `deno run -A npm:pkg@1.0.0` downloads and runs an npm or JSR package like npx does
    const i = rest.findIndex(t => /^(npm|jsr):/.test(t.v))
    if (i > 0) { cmd = 'npx'; rest = rest.slice(i).map((t, k) => (k ? t : { ...t, v: t.v.replace(/^(npm|jsr):\/?/, '') })) }
  }
  const first = rest[0]?.at ?? 0
  return { cmd, program, args: rest.map(t => t.v), at: rest.map(t => t.at), offset: Math.max(0, first), ...(script !== undefined ? { script } : {}), inlineEnv }
}

/** JSON path of an effective argument inside the original server entry. */
export const argPath = (server: string, l: Launched, i: number) => `mcpServers.${server}.${(l.at[i] ?? -1) < 0 ? 'command' : `args[${l.at[i]}]`}`
/** The command line as written, for evidence. */
export const commandLine = (s: McpServerConfig) => [s.command, ...(s.args ?? [])].filter(x => x !== undefined).join(' ')

/** `pnpm dlx`, `yarn dlx`, `npm exec`, `npm x` and `bun x` fetch and run a package exactly like npx. */
export const runnerSubcommand = (cmd: string, first: string | undefined): boolean =>
  ((cmd === 'pnpm' || cmd === 'yarn') && first === 'dlx') || (cmd === 'npm' && (first === 'exec' || first === 'x')) || (cmd === 'bun' && first === 'x')

const NPM_VALUED = new Set(['--registry', '--cache', '--userconfig', '--prefix', '-w', '--workspace', '--loglevel', '-c', '--call'])
const PY_VALUED = new Set(['--with', '--with-editable', '--with-requirements', '-p', '--python', '--index', '--default-index', '--index-url', '-i', '--extra-index-url', '--find-links', '-f', '--cache-dir', '--directory', '--project', '--config-file', '--env-file', '--index-strategy', '--keyring-provider', '--resolution', '--prerelease', '--exclude-newer', '--refresh-package', '-c', '--constraints', '--overrides', '--pip-args'])
/**
 * Package a runner fetches and runs (npx, bunx, pnpx, uvx, npm exec, bun x, pnpm/yarn dlx), with its index in args.
 * npm runners: `--package=pkg`, `--package pkg` and `-p pkg` name it; otherwise it is the first positional argument.
 * uvx: `--from pkg` names it and the first positional is the entry point; there `-p` is the Python version, not a package.
 * `end` is the index of the last argument that belongs to the runner; `bin` the entry point when it differs from the package.
 */
export function runnerPackage(args: string[], cmd = 'npx'): { pkg: string; idx: number; end: number; bin?: string } | null {
  const py = cmd === 'uvx'
  const valued = py ? PY_VALUED : NPM_VALUED
  let named: { pkg: string; idx: number } | undefined
  for (let i = 0; i < args.length; i++) {
    const a = args[i]
    const inline = (py ? /^--from=(.+)$/ : /^--package=(.+)$/).exec(a)
    if (inline) { named ??= { pkg: inline[1], idx: i }; continue }
    if (py ? a === '--from' : a === '-p' || a === '--package') {
      const v = args[i + 1]
      if (v !== undefined && !v.startsWith('-')) { named ??= { pkg: v, idx: i + 1 }; i++ }
      continue
    }
    if (valued.has(a)) { i++; continue }
    if (a.startsWith('-')) continue
    if (named) return { ...named, end: py ? i : named.idx, bin: a }
    return { pkg: a, idx: i, end: i }
  }
  return named ? { ...named, end: named.idx } : null
}

/** Runner, package and version of a server, whatever the wrapper. `name` has no version; `version` is '' unless it is exact. */
export interface PackageRef { eco: 'npm' | 'pypi'; spec: string; name: string; version: string; pinned: boolean; idx: number; l: Launched; cmd: string; sub?: string }
export function packageRef(s: McpServerConfig): PackageRef | null {
  const l = launcher(s)
  const sub = runnerSubcommand(l.cmd, l.args[0])
  if (!RUNNERS.has(l.cmd) && !sub) return null
  const skip = sub ? 1 : 0
  const cmd = sub ? 'npx' : l.cmd
  const p = runnerPackage(l.args.slice(skip), cmd)
  if (!p) return null
  const eco = cmd === 'uvx' ? 'pypi' : 'npm'
  const spec = p.pkg
  const m = eco === 'npm' ? /^((?:@[^/@]+\/)?[^@]+)(?:@(.*))?$/.exec(spec) : /^([A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?(?:(?:===?|@)(.*))?$/.exec(spec)
  const version = m?.[2] && /^v?\d+\.\d+(\.\d+)*([-+.]?[0-9A-Za-z][\w.+-]*)?$/.test(m[2]) && (eco === 'pypi' || /^v?\d+\.\d+\.\d+/.test(m[2])) ? m[2].replace(/^v/, '') : ''
  // A git dependency is only fixed when it names a full commit hash
  const commit = /[@#][0-9a-f]{40}$/i.test(spec)
  return { eco, spec, name: m?.[1] ?? spec, version, pinned: !!version || commit, idx: p.idx + skip, l, cmd: l.cmd, ...(sub ? { sub: l.args[0] } : {}) }
}

/** Host side of a `-v` spec, Windows-aware: `C:\\Users\\me:/data:ro` -> `C:\\Users\\me`, `/etc:/x` -> `/etc`. */
export function volumeSource(spec: string): string {
  const v = spec.trim()
  const drive = /^[A-Za-z]:[\\/]/.test(v) ? 2 : 0
  const i = v.indexOf(':', drive)
  return i < 0 ? v : v.slice(0, i)
}

/** `docker run` / `podman run` options that take a separate value. Shared by MCPS-SC-004 and the container hardening to find where the image starts. */
export const VALUE_FLAGS = new Set(['-v', '--volume', '--mount', '-e', '--env', '--env-file', '--network', '--net', '--network-alias', '--pid', '--ipc', '--uts', '--userns', '--cgroupns', '--user', '-u', '--name', '-w', '--workdir', '--memory', '-m', '--memory-swap', '--pids-limit', '--cpus', '--cpu-shares', '-c', '--cap-drop', '--cap-add', '--security-opt', '--tmpfs', '--entrypoint', '-p', '--publish', '--expose', '--device', '--device-cgroup-rule', '--add-host', '--dns', '--dns-search', '--dns-option', '--group-add', '--label', '-l', '--label-file', '--hostname', '-h', '--volumes-from', '--runtime', '--platform', '--restart', '--ulimit', '--log-driver', '--log-opt', '--gpus', '--cidfile', '--sysctl', '--shm-size', '--stop-signal', '--stop-timeout', '--mac-address', '--ip', '--ip6', '--link', '--pull', '--storage-opt', '--health-cmd', '--health-interval', '--health-retries', '--health-timeout', '--health-start-period', '--isolation', '--kernel-memory', '--blkio-weight', '--cgroup-parent', '--detach-keys', '--domainname', '--oom-score-adj', '--attach', '-a', '--annotation'])
/** Global docker/podman options (before the subcommand) that take a value, such as `-H tcp://host`. */
const GLOBAL_VALUE_FLAGS = new Set(['-H', '--host', '-c', '--context', '--config', '-l', '--log-level', '--tlscacert', '--tlscert', '--tlskey', '--url', '--connection', '--root', '--runroot'])

/** Image of a `docker|podman [global options] [container] run [options] IMAGE [args]` argv, with its index; null for other subcommands. */
export function containerImage(args: string[]): { image: string; idx: number } | null {
  let i = 0
  for (; i < args.length && args[i].startsWith('-'); i++) if (GLOBAL_VALUE_FLAGS.has(args[i])) i++
  if (args[i] === 'container') i++
  if (args[i] !== 'run') return null
  for (i++; i < args.length; i++) {
    const a = args[i]
    if (a === '--') { i++; break }
    if (!a.startsWith('-')) break
    if (!a.includes('=') && VALUE_FLAGS.has(a)) i++
  }
  return i < args.length ? { image: args[i], idx: i } : null
}

/** Pinned by content: `name@sha256:<64 hex>` (with or without a tag). */
export const imagePinned = (image: string) => /@sha256:[0-9a-f]{64}$/i.test(image)
/** Tag of an image reference; a registry port (`localhost:5000/img`) is not a tag. Empty when there is none. */
export const imageTag = (image: string) => { const ref = image.replace(/@.*$/, ''); const c = ref.indexOf(':', ref.lastIndexOf('/') + 1); return c < 0 ? '' : ref.slice(c + 1) }
/** Repository of an image reference, without tag or digest (`localhost:5000/img:1.0@sha256:…` → `localhost:5000/img`). */
export const imageName = (image: string) => { const ref = image.replace(/@.*$/, ''); const c = ref.indexOf(':', ref.lastIndexOf('/') + 1); return c < 0 ? ref : ref.slice(0, c) }
