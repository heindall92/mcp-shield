import { stringify } from 'smol-toml'
import type { McpConfig, McpServerConfig } from '../types/mcp.types'
import type { ClientId } from './parse'
import { setOwn } from './ownKeys'

/** Clients that open HTTP servers by themselves from this file. Claude Desktop, which shares the generic format, does not. */
export const speaksRemote = (c: ClientId | undefined) => !!c && c !== 'generic'

const REF = /\$\{(?!env:|input:|workspaceFolder)([A-Za-z_][A-Za-z0-9_]*)\}/g
/** Rewrite every `${NAME}` of a value tree with the client's own syntax. */
function mapStrings<T>(v: T, f: (s: string) => string): T {
  if (typeof v === 'string') return f(v) as T
  if (Array.isArray(v)) return v.map(x => mapStrings(x, f)) as T
  if (v && typeof v === 'object') { const o: Record<string, unknown> = {}; for (const [k, x] of Object.entries(v)) setOwn(o, k, mapStrings(x, f)); return o as T }
  return v
}
const each = (cfg: McpConfig, f: (s: McpServerConfig) => unknown) => { const o: Record<string, unknown> = {}; for (const [n, s] of Object.entries(cfg.mcpServers)) setOwn(o, n, f(s)); return o }
const json = (v: unknown) => JSON.stringify(v, null, 2)

/** Codex reads variables by name (env_vars, env_http_headers, bearer_token_env_var) and does not expand `${NAME}`. */
function codexServer(s: McpServerConfig) {
  const o: Record<string, unknown> = {}
  if (s.url) o.url = s.url
  if (s.command) o.command = s.command
  if (s.args?.length) o.args = s.args.map(a => a.replace('${PWD}:', '.:'))
  const vars: string[] = [], env: Record<string, string> = {}
  for (const [k, v] of Object.entries(s.env ?? {})) if (v === `\${${k}}`) vars.push(k); else setOwn(env, k, v)
  if (vars.length) o.env_vars = vars
  if (Object.keys(env).length) o.env = env
  const byEnv: Record<string, string> = {}, plain: Record<string, string> = {}
  for (const [k, v] of Object.entries(s.headers ?? {})) {
    const whole = /^\$\{(\w+)\}$/.exec(v), bearer = /^Bearer \$\{(\w+)\}$/i.exec(v)
    if (bearer && k.toLowerCase() === 'authorization') o.bearer_token_env_var = bearer[1]
    else if (whole) setOwn(byEnv, k, whole[1])
    else setOwn(plain, k, v)
  }
  if (Object.keys(byEnv).length) o.env_http_headers = byEnv
  if (Object.keys(plain).length) o.http_headers = plain
  if (s.disabled) o.enabled = false
  return o
}

export interface NativeFile { text: string; name: string; mime: string }
/** The hardened configuration in the format of the client the file came from, ready to paste back. */
export function toClientFormat(cfg: McpConfig, client: ClientId = 'generic'): NativeFile {
  const file = (v: unknown): NativeFile => ({ text: json(v), name: 'mcp.hardened.json', mime: 'application/json' })
  switch (client) {
    case 'vscode': case 'vscode-settings': {
      const servers = mapStrings(each(cfg, s => ({ ...s, type: s.url ? s.type ?? 'http' : 'stdio' })), x => x.replace(/\$\{PWD\}/g, '${workspaceFolder}').replace(REF, '${env:$1}'))
      return file(client === 'vscode' ? { servers } : { mcp: { servers } })
    }
    case 'zed': return file({ context_servers: mapStrings(each(cfg, ({ type: _t, disabled, ...s }) => ({ ...s, ...(disabled ? { enabled: false } : {}) })), x => x.replace('${PWD}:', '.:')) })
    case 'opencode': return file({ mcp: mapStrings(each(cfg, s => s.url
      ? { type: 'remote', url: s.url, ...(s.headers ? { headers: s.headers } : {}), enabled: !s.disabled }
      : { type: 'local', command: [s.command, ...(s.args ?? [])], ...(s.env ? { environment: s.env } : {}), enabled: !s.disabled }), x => x.replace(REF, '{env:$1}')) })
    case 'gemini': return file({ mcpServers: each(cfg, ({ type, url, ...s }) => (url ? { ...(type === 'sse' ? { url } : { httpUrl: url }), ...s } : s)) })
    case 'codex': return { text: stringify({ mcp_servers: each(cfg, codexServer) }), name: 'config.hardened.toml', mime: 'application/toml' }
    case 'claude-code': return file({ mcpServers: each(cfg, s => (s.url ? { ...s, type: s.type ?? 'http' } : s)) })
    default: return file(cfg)
  }
}
