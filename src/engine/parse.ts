import type { McpConfig, McpServerConfig, McpToolDefinition } from '../types/mcp.types'
import type { Lang } from '../i18n/lang'
import { pick } from '../i18n/lang'
import { hasOwn, setOwn } from './ownKeys'
import { parse as parseToml } from 'smol-toml'

/** 1 MiB is ~100× a large real mcp.json; bigger input is refused before parsing. */
export const MAX_INPUT_BYTES = 1024 * 1024
export const MAX_SERVERS = 500

/** Whose file it is: the fixed configuration is written back in the same format. */
export type ClientId = 'generic' | 'claude-code' | 'gemini' | 'vscode' | 'vscode-settings' | 'zed' | 'opencode' | 'codex'
export interface ParseResult { config?: McpConfig; error?: string; warnings: string[]; format?: string; client?: ClientId }

/** Remove // and /* *\/ comments and trailing commas outside of strings (JSONC, as used by VS Code / Cursor). */
export function stripJsonc(src: string): string {
  let out = ''
  let i = 0
  let inStr = false
  while (i < src.length) {
    const c = src[i], n = src[i + 1]
    if (inStr) {
      out += c
      if (c === '\\') { out += n ?? ''; i += 2; continue }
      if (c === '"') inStr = false
      i++; continue
    }
    if (c === '"') { inStr = true; out += c; i++; continue }
    if (c === '/' && n === '/') { while (i < src.length && src[i] !== '\n') i++; continue }
    if (c === '/' && n === '*') { const end = src.indexOf('*/', i + 2); i = end < 0 ? src.length : end + 2; out += ' '; continue }
    out += c; i++
  }
  // trailing commas: , followed by whitespace then } or ] (strings already preserved above, re-scan safely)
  let res = '', s = false
  for (let k = 0; k < out.length; k++) {
    const c = out[k]
    if (s) { res += c; if (c === '\\') { res += out[++k] ?? '' } else if (c === '"') s = false; continue }
    if (c === '"') { s = true; res += c; continue }
    if (c === ',') { let j = k + 1; while (j < out.length && /\s/.test(out[j])) j++; if (out[j] === '}' || out[j] === ']') continue }
    res += c
  }
  return res
}

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v)
const strMap = (v: unknown, where: string, warn: (s: string) => void): Record<string, string> | undefined => {
  if (v === undefined) return undefined
  if (!isObj(v)) { warn(where); return undefined }
  const o: Record<string, string> = {}
  for (const [k, x] of Object.entries(v)) if (x !== null && x !== undefined) setOwn(o, k, typeof x === 'string' ? x : JSON.stringify(x))
  return o
}

type Bag = Record<string, unknown>
interface Group { servers: Bag; scope?: string; /** Client-wide setting that approves every tool. */ approveAll?: string }
interface Found { client: ClientId; format: string; groups: Group[]; bare?: boolean; lenient?: boolean }

/** Codex keeps its servers in config.toml. JSON always starts with { or [ followed by a value. */
const looksLikeToml = (src: string) => !src.startsWith('{') && (/^\s*\[{1,2}\s*[\w"'][^\]\n]*\]{1,2}\s*(#.*)?$/m.test(src) || /^\s*[\w.-]+\s*=\s*\S/.test(src))
const looksLikeServer = (v: unknown): v is Bag => isObj(v) && (typeof v.command === 'string' || Array.isArray(v.command) || typeof v.url === 'string' || typeof v.httpUrl === 'string' || typeof v.serverUrl === 'string')

/** Find the server block of every supported client. Several blocks in the same file are all read. */
function findServers(j: Bag, toml: boolean): Found | null {
  if (isObj(j.mcp_servers)) return { client: 'codex', format: 'mcp_servers (Codex)', groups: [{ servers: j.mcp_servers, approveAll: j.approval_policy === 'never' ? 'approval_policy' : undefined }] }
  if (toml) return null
  if (isObj(j.context_servers)) {
    const agent = isObj(j.agent) ? j.agent : {}
    const approveAll = agent.always_allow_tool_actions === true ? 'always_allow_tool_actions' : isObj(agent.tool_permissions) && agent.tool_permissions.default === 'allow' ? 'tool_permissions' : undefined
    return { client: 'zed', format: 'context_servers (Zed)', groups: [{ servers: j.context_servers, approveAll }] }
  }
  const mcp = isObj(j.mcp) ? j.mcp : undefined
  const groups: Group[] = []
  if (isObj(j.mcpServers)) groups.push({ servers: j.mcpServers })
  // Claude Code (~/.claude.json) also keeps servers per project
  if (isObj(j.projects)) for (const [path, p] of Object.entries(j.projects)) if (isObj(p) && isObj(p.mcpServers) && Object.keys(p.mcpServers).length) groups.push({ servers: p.mcpServers, scope: path.split(/[\\/]/).filter(Boolean).pop() ?? path })
  const fromMcpServers = groups.length
  if (isObj(j.servers)) groups.push({ servers: j.servers })
  if (mcp && isObj(mcp.servers)) groups.push({ servers: mcp.servers })
  else if (mcp && !groups.length && Object.values(mcp).some(v => isObj(v) && (v.type === 'local' || v.type === 'remote' || Array.isArray(v.command)))) return { client: 'opencode', format: 'mcp (OpenCode)', groups: [{ servers: JSON.parse(JSON.stringify(mcp).replace(/\{env:([A-Za-z_]\w*)\}/g, '$${$1}')) as Bag }] } // {env:X} is its ${X}
  if (groups.length) {
    const all = groups.flatMap(g => Object.values(g.servers)).filter(isObj)
    if (fromMcpServers && (isObj(j.projects) && !isObj(j.mcpServers) || groups.some(g => g.scope))) return { client: 'claude-code', format: 'mcpServers (Claude Code)', groups }
    if (fromMcpServers) return all.some(s => typeof s.httpUrl === 'string' || typeof s.trust === 'boolean') ? { client: 'gemini', format: 'mcpServers (Gemini CLI)', groups } : { client: 'generic', format: 'mcpServers', groups }
    return isObj(j.servers) ? { client: 'vscode', format: 'servers (VS Code)', groups } : { client: 'vscode-settings', format: 'mcp.servers (VS Code settings)', groups }
  }
  if ('mcpServers' in j || 'servers' in j) return null
  // Snippets copied from a README often come without the root key
  if (looksLikeServer(j)) return { client: 'generic', format: 'mcpServers', groups: [{ servers: { server: j } }], bare: true }
  if (Object.values(j).some(looksLikeServer)) return { client: 'generic', format: 'mcpServers', groups: [{ servers: j }], bare: true, lenient: true }
  return null
}

const names = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [])
/** Every client names this differently; what matters is which tools run without asking. */
function readApproval(v: Bag): { field: string; list: string[] } | undefined {
  if (v.trust === true) return { field: 'trust', list: ['*'] }
  for (const field of ['autoApprove', 'alwaysAllow', 'autoAllow', 'auto_approve']) {
    if (v[field] === true) return { field, list: ['*'] }
    const list = names(v[field])
    if (list.length) return { field, list }
  }
  if (v.default_tools_approval_mode === 'approve') return { field: 'default_tools_approval_mode', list: ['*'] }
  if (isObj(v.tools)) { // Codex: [mcp_servers.x.tools.<tool>] approval_mode = "approve"
    const list = Object.entries(v.tools).filter(([, t]) => isObj(t) && t.approval_mode === 'approve').map(([k]) => k)
    if (list.length) return { field: 'tools', list }
  }
  return undefined
}

function readServer(name: string, v: Bag, L: (es: string, en: string) => string, warnings: string[]): McpServerConfig {
  const s: McpServerConfig = {}
  const text = (xs: unknown[]) => xs.filter(a => a !== null && a !== undefined).map(a => (typeof a === 'string' ? a : String(a)))
  // Older Zed files nest the program: command: { path, args, env }
  const cmd = isObj(v.command) ? v.command : undefined
  const src: Bag = cmd ? { ...v, command: cmd.path, args: cmd.args ?? v.args, env: cmd.env ?? v.env } : v
  if (typeof src.command === 'string') s.command = src.command
  else if (Array.isArray(src.command)) { const [c, ...rest] = text(src.command); if (c !== undefined) { s.command = c; if (rest.length) s.args = rest } } // OpenCode
  else if (src.command !== undefined) warnings.push(L(`"${name}.command" no es texto.`, `"${name}.command" is not a string.`))
  if (Array.isArray(src.args)) s.args = [...(s.args ?? []), ...text(src.args)]
  else if (typeof src.args === 'string') s.args = [src.args]
  if (typeof v.httpUrl === 'string') { s.url = v.httpUrl; s.type = 'http' } // Gemini CLI
  else if (typeof v.url === 'string') s.url = v.url
  else if (typeof v.serverUrl === 'string') s.url = v.serverUrl // Windsurf
  if (typeof v.type === 'string' && v.type !== 'local' && v.type !== 'remote') s.type = v.type
  else if (typeof v.transport === 'string') s.type = v.transport
  const bag = (x: unknown, field: string) => strMap(x, L(`"${name}.${field}" no es un objeto.`, `"${name}.${field}" is not an object.`), w => warnings.push(w))
  const env = bag(src.env ?? v.environment, 'env')
  // Codex forwards variables by name: they are references already
  const forwarded = names(Array.isArray(v.env_vars) ? v.env_vars.map(x => (isObj(x) ? x.name : x)) : undefined)
  if (env || forwarded.length) { s.env = env ?? {}; for (const k of forwarded) if (!hasOwn(s.env, k)) setOwn(s.env, k, `\${${k}}`) }
  const headers = bag(v.headers ?? v.http_headers, 'headers')
  const byEnv = bag(v.env_http_headers, 'env_http_headers')
  const bearer = typeof v.bearer_token_env_var === 'string' ? v.bearer_token_env_var : ''
  if (headers || byEnv || bearer) {
    s.headers = headers ?? {}
    for (const [k, x] of Object.entries(byEnv ?? {})) setOwn(s.headers, k, `\${${x}}`)
    if (bearer) s.headers.Authorization = `Bearer \${${bearer}}`
  }
  if (Array.isArray(v.tools)) s.tools = v.tools.filter(isObj).map(t => ({ name: String(t.name ?? '?'), description: typeof t.description === 'string' ? t.description : undefined, inputSchema: isObj(t.inputSchema) ? t.inputSchema : undefined }) as McpToolDefinition)
  const approval = readApproval(v)
  if (approval) { s.autoApprove = approval.list; s.approvalField = approval.field }
  if (v.disabled === true || v.enabled === false) s.disabled = true
  if (!s.command && !s.url) warnings.push(L(`"${name}" no tiene "command" ni "url".`, `"${name}" has neither "command" nor "url".`))
  return s
}

/**
 * Names repeated inside the same object. JSON.parse keeps the last one silently, so a file can show a harmless
 * server first and run a different one: the person reviewing the file must know.
 */
export function duplicateKeys(src: string): string[] {
  const text = stripJsonc(src)
  const dup = new Set<string>()
  const stack: (Set<string> | null)[] = []
  for (let i = 0; i < text.length; i++) {
    const c = text[i]
    if (c === '{') stack.push(new Set())
    else if (c === '[') stack.push(null)
    else if (c === '}' || c === ']') stack.pop()
    else if (c === '"') {
      const start = i++
      while (i < text.length && text[i] !== '"') i += text[i] === '\\' ? 2 : 1
      const keys = stack[stack.length - 1]
      if (!keys) continue
      let j = i + 1
      while (/\s/.test(text[j] ?? '')) j++
      if (text[j] !== ':') continue
      let key: string
      try { key = JSON.parse(text.slice(start, i + 1)) } catch { continue }
      if (keys.has(key)) dup.add(key); else keys.add(key)
    }
  }
  return [...dup].slice(0, 10)
}

/** Parse any common MCP client config into the canonical { mcpServers } shape. Never throws. */
export function parseMcp(text: string, lang: Lang = 'es'): ParseResult {
  const L = (es: string, en: string) => pick(lang, es, en)
  const warnings: string[] = []
  try {
    if (typeof text !== 'string') return { error: L('Entrada no válida.', 'Invalid input.'), warnings }
    const bytes = new Blob([text]).size
    if (bytes > MAX_INPUT_BYTES) return { error: L(`Archivo demasiado grande (${(bytes / 1048576).toFixed(1)} MB). Límite: 1 MB.`, `File too large (${(bytes / 1048576).toFixed(1)} MB). Limit: 1 MB.`), warnings }
    const src = text.replace(/^\uFEFF/, '').trim()
    if (!src) return { error: L('El archivo está vacío.', 'The file is empty.'), warnings }
    let j: unknown
    const toml = looksLikeToml(src)
    if (toml) try { j = parseToml(src) } catch (e) {
      const line = (e as { line?: number }).line
      return { error: L(`TOML no válido${line ? ` (línea ${line})` : ''}: revisa corchetes, comillas y signos igual.`, `Invalid TOML${line ? ` (line ${line})` : ''}: check brackets, quotes and equals signs.`), warnings }
    } else try { j = JSON.parse(src) } catch {
      try { j = JSON.parse(stripJsonc(src)); warnings.push(L('Se aceptaron comentarios / comas finales (JSONC).', 'Accepted comments / trailing commas (JSONC).')) } catch (e) {
        const m = /position (\d+)/.exec((e as Error).message)
        const pos = m ? Number(m[1]) : -1
        const line = pos >= 0 ? stripJsonc(src).slice(0, pos).split('\n').length : 0
        return { error: L(`JSON no válido${line ? ` (línea ${line})` : ''}: revisa comillas, llaves y comas.`, `Invalid JSON${line ? ` (line ${line})` : ''}: check quotes, braces and commas.`), warnings }
      }
    }
    if (!isObj(j)) return { error: L('Se esperaba un objeto JSON con "mcpServers" o "servers".', 'Expected a JSON object with "mcpServers" or "servers".'), warnings }
    if (!toml) for (const k of duplicateKeys(src)) warnings.push(L(`La clave "${k}" está repetida: el cliente usa la última y la anterior queda oculta. Solo se analiza la última.`, `Key "${k}" appears twice: the client uses the last one and hides the earlier one. Only the last one is analysed.`))
    const found = findServers(j, toml)
    if (!found) {
      if ('mcpServers' in j || 'servers' in j || 'context_servers' in j || 'mcp_servers' in j) return { error: L('"mcpServers" debe ser un objeto { "nombre": { … } }.', '"mcpServers" must be an object { "name": { … } }.'), warnings }
      return { error: L('No se encontró ningún bloque de servidores MCP: "mcpServers" (Claude, Cursor, Gemini, Windsurf, Cline), "servers" (VS Code), "context_servers" (Zed), "mcp" (OpenCode) o [mcp_servers] (Codex).', 'No MCP server block found: "mcpServers" (Claude, Cursor, Gemini, Windsurf, Cline), "servers" (VS Code), "context_servers" (Zed), "mcp" (OpenCode) or [mcp_servers] (Codex).'), warnings }
    }
    const { client, format, groups } = found
    if (found.bare) warnings.push(L('No hay clave raíz: se ha leído como una lista de servidores.', 'There is no root key: read as a list of servers.'))
    const total = groups.reduce((n, g) => n + Object.keys(g.servers).length, 0)
    if (total > MAX_SERVERS) return { error: L(`Demasiados servidores (${total}). Límite: ${MAX_SERVERS}.`, `Too many servers (${total}). Limit: ${MAX_SERVERS}.`), warnings }
    const mcpServers: Record<string, McpServerConfig> = {}
    const off: string[] = []
    for (const g of groups) for (const [key, v] of Object.entries(g.servers)) {
      if (!isObj(v)) { if (!found.lenient) warnings.push(L(`"${key}" no es un objeto; se ignora.`, `"${key}" is not an object; ignored.`)); continue }
      let name = key
      // The same name in two scopes (user and project) is two different servers
      for (let n = 2; hasOwn(mcpServers, name); n++) name = `${key} (${g.scope || n}${n > 2 && g.scope ? ` ${n}` : ''})`
      const s = readServer(name, v, L, warnings)
      if (g.approveAll && !s.autoApprove) { s.autoApprove = ['*']; s.approvalField = g.approveAll }
      if (s.disabled) off.push(name)
      setOwn(mcpServers, name, s)
    }
    if (off.length) warnings.push(L(`Desactivados en el cliente, pero analizados igual: ${off.slice(0, 6).join(', ')}${off.length > 6 ? '…' : ''}.`, `Disabled in the client but analysed anyway: ${off.slice(0, 6).join(', ')}${off.length > 6 ? '…' : ''}.`))
    // A bare tools/list snapshot pasted at root is also accepted
    return { config: { mcpServers }, warnings, format, client }
  } catch {
    return { error: L('No se pudo analizar el archivo.', 'Could not parse the file.'), warnings }
  }
}
