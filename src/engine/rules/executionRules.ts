import type { Rule, Finding, Severity } from '../../types/mcp.types'
import { pick } from '../../i18n/lang'
import { mk, launcher, argPath, commandLine, shellSegments, containerImage, programName } from './util'

/** Download piped into an interpreter: `curl … | bash`, `bash <(curl …)`, `eval "$(wget …)"`, `iex (irm …)`. */
const FETCH = String.raw`\b(curl|wget|fetch|iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|downloadfile|start-bitstransfer|certutil|bitsadmin)\b`
const INTERPRETER = String.raw`(sudo\s+(-\S+\s+)*)?([\w./-]*/)?(ba|z|da|k|a|fi)?sh\b|(sudo\s+(-\S+\s+)*)?([\w./-]*/)?(python[\d.]*|node|perl|ruby|php|osascript|deno|bun)\b|iex\b|invoke-expression\b|powershell\b|pwsh\b`
const DOWNLOAD_EXEC = [
  new RegExp(String.raw`${FETCH}[\s\S]*\|\s*(${INTERPRETER})`, 'i'),
  new RegExp(String.raw`(<\(|\$\(|\x60)\s*${FETCH}`, 'i'),
  new RegExp(String.raw`\b(iex|invoke-expression)\b[\s\S]*${FETCH}`, 'i'),
  // download to a file and run it in the same script
  new RegExp(String.raw`${FETCH}[\s\S]*(\s-[a-z]*o\b|--output|--remote-name|-outfile|downloadfile|>|\bwget\b)[\s\S]*(&&|;|\n)\s*(chmod\s+\S*x\S*|${INTERPRETER}|\.\/|&\s)`, 'i'),
]
const OBFUSCATED = /base64\s+(-d|-D|--decode)[\s\S]*\|\s*\S*(sh|python[\d.]*|node|perl)\b|frombase64string|\batob\s*\(/i
/** PowerShell only: in other programs `-e` is an ordinary option. */
const ENCODED = /\b(powershell|pwsh)\b[\s\S]*\s[-/]e(c|nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{16,}/i
const INLINE_CODE: Record<string, RegExp> = { python: /^-c$/, node: /^(-e|--eval|-p|--print)$/, bun: /^(-e|--eval)$/, perl: /^-e$/i, ruby: /^-e$/, php: /^-r$/, deno: /^eval$/, osascript: /^-e$/ }
const NETWORK_OR_EXEC = /https?:\/\/|\burllib|\brequests\b|\bfetch\s*\(|\bsocket\b|child_process|\bexec(Sync|File)?\s*\(|\beval\s*\(|\bsubprocess\b|os\.system|spawn/i
/** Anyone on the machine (or any download) can write here, so the file may not be the one that was reviewed. */
const VOLATILE = /^(\/private)?(\/tmp|\/var\/tmp|\/dev\/shm)\/|^(%TEMP%|%TMP%|\$env:TEMP|\$\{?TMPDIR\}?)|[\\/]AppData[\\/]Local[\\/]Temp[\\/]|[\\/]Downloads[\\/]/i

export const inlineExecution: Rule = {
  id: 'MCPS-SC-007', category: 'supply-chain', name: { es: 'Código en línea o descargado al arrancar', en: 'Inline or downloaded code at startup' },
  check: ({ serverName, server, lang }) => {
    const L = (es: string, en: string) => pick(lang, es, en)
    if (!server.command) return []
    const l = launcher(server)
    const line = commandLine(server)
    const location = l.script === undefined ? `mcpServers.${serverName}.command` : `mcpServers.${serverName}.args`
    const f = (severity: Severity, es: string, en: string, detailEs: string, detailEn: string, fixEs: string, fixEn: string, cwe: string, loc = location) =>
      [mk({ ruleId: 'MCPS-SC-007', category: 'supply-chain', severity, server: serverName, title: L(es, en), detail: L(detailEs, detailEn), evidence: line, location: loc, remediation: L(fixEs, fixEn), cwe })]
    const shell = l.script ?? (/[|;&]|\$\(/.test(line) ? line : '')
    if (DOWNLOAD_EXEC.some(re => re.test(shell))) return f('critical', 'Descarga y ejecuta código en cada arranque (curl | bash)', 'Downloads and runs code on every start (curl | bash)',
      'Quien controle esa URL, o la red hasta ella, ejecuta lo que quiera en tu equipo con tus permisos cada vez que abres el cliente. No hay versión, firma ni nada que revisar.',
      'Whoever controls that URL, or the network path to it, runs anything on your machine with your permissions every time you open the client. There is no version, signature or anything to review.',
      'Quita el servidor. Descarga el script una vez, revísalo y guárdalo en tu repositorio, o usa un paquete con versión fija.', 'Remove the server. Download the script once, review it and keep it in your repository, or use a package with a pinned version.', 'CWE-494')
    if (OBFUSCATED.test(shell || line) || ENCODED.test(line)) return f('critical', 'Comando codificado u ofuscado', 'Encoded or obfuscated command',
      'El comando va codificado (Base64 o -EncodedCommand), así que nadie puede revisar lo que hace. Un servidor MCP legítimo no lo necesita.', 'The command is encoded (Base64 or -EncodedCommand), so nobody can review what it does. A legitimate MCP server does not need it.',
      'Quita el servidor y decodifica el contenido en un entorno aislado antes de confiar en él.', 'Remove the server and decode the content in an isolated environment before trusting it.', 'CWE-506')
    const remote = /^(deno|node|bun|python[\d.]*)$/.test(l.cmd) ? l.args.findIndex(a => /^https?:\/\//i.test(a)) : -1
    if (remote >= 0 && l.args.slice(0, remote).every(a => a.startsWith('-') || a === 'run')) return f('high', `${l.cmd} ejecuta código desde una URL`, `${l.cmd} runs code from a URL`,
      'El código se descarga de una dirección cuyo contenido puede cambiar sin aviso.', 'The code is downloaded from an address whose content can change without notice.',
      'Usa un paquete con versión fija o una copia revisada en tu repositorio.', 'Use a package with a pinned version or a reviewed copy in your repository.', 'CWE-494', argPath(serverName, l, remote))
    const family = l.cmd.replace(/[\d.]+$/, '')
    const code = Object.prototype.hasOwnProperty.call(INLINE_CODE, family) ? l.args.findIndex(a => INLINE_CODE[family].test(a)) : -1
    if (code >= 0) {
      const risky = NETWORK_OR_EXEC.test(l.args.slice(code + 1).join(' '))
      return f(risky ? 'high' : 'medium', `Código ${family} incrustado en la configuración`, `${family} code embedded in the configuration`,
        `El servidor es un fragmento de código dentro del propio fichero${risky ? ' que además abre conexiones o lanza procesos' : ''}: queda fuera de la revisión de código, del control de versiones de paquetes y de los antivirus.`,
        `The server is a code fragment inside the file itself${risky ? ' that also opens connections or starts processes' : ''}: it escapes code review, package versioning and antivirus.`,
        'Muévelo a un fichero versionado y revisado, o a un paquete con versión fija.', 'Move it to a versioned and reviewed file, or to a package with a pinned version.', 'CWE-94', argPath(serverName, l, code))
    }
    const target = [server.command, ...l.args.filter(a => !a.startsWith('-')).slice(0, 1)].find(x => VOLATILE.test(x))
    if (target && !['docker', 'podman'].includes(l.cmd) && !['npx', 'uvx', 'bunx', 'pnpx'].includes(l.cmd)) return f('medium', 'El ejecutable está en una carpeta temporal o de descargas', 'The executable lives in a temporary or downloads folder',
      'En esas carpetas escribe cualquier programa o usuario del equipo: el fichero que se ejecuta puede no ser el que revisaste.', 'Any program or user on the machine writes to those folders: the file that runs may not be the one you reviewed.',
      'Muévelo a una carpeta del proyecto con permisos solo para tu usuario.', 'Move it to a project folder only your user can write to.', 'CWE-427')
    if (l.script !== undefined && shellSegments(l.script).length > 1) return f('low', 'Arranca con varios comandos encadenados en un shell', 'Starts with several commands chained in a shell',
      'El servidor es un guion de shell, no un único programa: cada eslabón se ejecuta con tus permisos y esta herramienta solo puede analizar el principal.', 'The server is a shell script, not a single program: every link runs with your permissions and this tool can only analyse the main one.',
      'Deja un solo programa en "command" y sus argumentos en "args"; usa "cwd" y "env" en vez de cd y export.', 'Leave a single program in "command" and its arguments in "args"; use "cwd" and "env" instead of cd and export.', 'CWE-78')
    return []
  },
}

const OFF = /^(0|false|no|off|none|disable[d]?)$/i
const ON = /^(1|true|yes|on)$/i
type EnvHit = { kind: 'inject' | 'tls' | 'registry' | 'auth'; severity: Severity }
/** What an environment variable does to the process, when it is dangerous. */
export function dangerousEnv(key: string, value: string): EnvHit | null {
  const k = key.toUpperCase(), v = value.trim()
  if (!v && /^(CURL_CA_BUNDLE|REQUESTS_CA_BUNDLE|SSL_CERT_FILE)$/.test(k)) return { kind: 'tls', severity: 'high' }
  if (!v) return null
  if (/^(LD_PRELOAD|LD_AUDIT|DYLD_INSERT_LIBRARIES|BASH_ENV|PERL5OPT|RUBYOPT|JAVA_TOOL_OPTIONS|PYTHONSTARTUP|PROMPT_COMMAND|GIT_SSH_COMMAND|GIT_EXTERNAL_DIFF|GIT_PROXY_COMMAND|NODE_REPL_EXTERNAL_MODULE)$/.test(k)) return { kind: 'inject', severity: 'high' }
  if (k === 'NODE_OPTIONS') return /(^|\s)(-r|--require|--import|--loader|--experimental-loader|--inspect(-brk)?|--eval|-e)(=|\s|$)/.test(v) ? { kind: 'inject', severity: 'high' } : /tls-(min|cipher)|insecure/i.test(v) ? { kind: 'tls', severity: 'medium' } : null
  if (k === 'NODE_TLS_REJECT_UNAUTHORIZED' || k === 'PYTHONHTTPSVERIFY') return v === '0' ? { kind: 'tls', severity: 'high' } : null
  if (/^(GIT_SSL_NO_VERIFY|DENO_TLS_CA_STORE_DISABLE)$/.test(k) || /(SKIP|DISABLE|NO)_?(TLS|SSL)_?(VERIFY|VERIFICATION|CHECK)?$|(TLS|SSL)_?(SKIP|NO)_?(VERIFY|VERIFICATION)|ALLOW_?INSECURE|INSECURE_?(SKIP|TLS|SSL)/.test(k)) return ON.test(v) ? { kind: 'tls', severity: 'high' } : null
  if (/^NPM_CONFIG_STRICT[_-]SSL$/.test(k) || /(VERIFY_?(SSL|TLS|CERTS?)|(SSL|TLS|CERTS?)_?VERIFY|SSL_VERIFICATION|TLS_REJECT_UNAUTHORIZED)$/.test(k)) return OFF.test(v) ? { kind: 'tls', severity: 'high' } : null
  if (/^DANGEROUSLY_/.test(k)) return OFF.test(v) ? null : { kind: 'auth', severity: 'high' }
  if (/^(NPM_CONFIG_REGISTRY|PIP_INDEX_URL|PIP_EXTRA_INDEX_URL|UV_INDEX(_URL)?|UV_DEFAULT_INDEX|UV_EXTRA_INDEX_URL|BUN_CONFIG_REGISTRY|YARN_REGISTRY)$/.test(k)) return officialRegistry(v) ? null : { kind: 'registry', severity: /^http:/i.test(v) ? 'high' : 'medium' }
  return null
}
const officialRegistry = (u: string) => { try { const x = new URL(u); return x.protocol === 'https:' && ['registry.npmjs.org', 'registry.yarnpkg.com', 'pypi.org', 'files.pythonhosted.org', 'npm.jsr.io'].includes(x.hostname) } catch { return false } }
const REGISTRY_FLAG = /^(--registry|--index-url|--extra-index-url|--default-index|--index|-i)$/
/** Same check for a command-line option; `next` is the following argument. */
export function dangerousArg(a: string, next: string | undefined, runner: boolean): (EnvHit & { takesNext: boolean }) | null {
  const eq = a.startsWith('--') ? a.indexOf('=') : -1
  const flag = eq > 0 ? a.slice(0, eq) : a
  const val = eq > 0 ? a.slice(eq + 1) : undefined
  if (/^--(insecure|allow-http|ignore-certificate-errors|ignore-https-errors|no-verify-ssl|no-ssl-verify|skip-tls-verify|insecure-skip-tls-verify|no-check-certificate|disable-ssl-verification|unsafely-ignore-certificate-errors|allow-insecure-host|trusted-host)$/i.test(flag)) return val !== undefined && OFF.test(val) ? null : { kind: 'tls', severity: flag === '--allow-http' ? 'medium' : 'high', takesNext: /^--(allow-insecure-host|trusted-host)$/.test(flag) && val === undefined }
  if (/^--(verify-ssl|ssl-verify|verify-tls|strict-ssl)$/i.test(flag) && OFF.test(val ?? next ?? '')) return { kind: 'tls', severity: 'high', takesNext: val === undefined }
  if (/^--dangerously-/i.test(flag)) return { kind: 'auth', severity: 'high', takesNext: false }
  if (runner && REGISTRY_FLAG.test(flag)) { const u = val ?? next ?? ''; return /^https?:/i.test(u) && !officialRegistry(u) ? { kind: 'registry', severity: /^http:/i.test(u) ? 'high' : 'medium', takesNext: val === undefined } : null }
  return null
}

export const processTampering: Rule = {
  id: 'MCPS-SC-008', category: 'supply-chain', name: { es: 'Entorno que inyecta código o desactiva TLS', en: 'Environment that injects code or disables TLS' },
  check: ({ serverName, server, lang }) => {
    const L = (es: string, en: string) => pick(lang, es, en)
    const out: Finding[] = []
    const TEXT: Record<EnvHit['kind'], { es: string; en: string; dEs: string; dEn: string; fEs: string; fEn: string; cwe: string }> = {
      inject: { es: 'carga código ajeno en el proceso del servidor', en: 'loads foreign code into the server process', dEs: 'Esta opción hace que se ejecute código que no es del paquete, antes que él y con sus credenciales. Un paquete fijado y revisado deja de serlo.', dEn: 'This option runs code that is not part of the package, before it and with its credentials. A pinned and reviewed package no longer is.', fEs: 'Quítala. Si depuras, hazlo fuera de la configuración que usa el agente.', fEn: 'Remove it. If you are debugging, do it outside the configuration the agent uses.', cwe: 'CWE-427' },
      tls: { es: 'desactiva la comprobación del certificado', en: 'turns certificate checks off', dEs: 'Sin comprobar el certificado, cualquiera en la red puede hacerse pasar por el servicio, leer los tokens y cambiar las respuestas que lee el modelo.', dEn: 'Without certificate checks, anyone on the network can impersonate the service, read the tokens and change the answers the model reads.', fEs: 'Quítala. Si el servicio usa una CA propia, indica el fichero de esa CA (NODE_EXTRA_CA_CERTS, SSL_CERT_FILE).', fEn: 'Remove it. If the service uses a private CA, point to its file instead (NODE_EXTRA_CA_CERTS, SSL_CERT_FILE).', cwe: 'CWE-295' },
      registry: { es: 'descarga paquetes de un registro no oficial', en: 'downloads packages from a non-official registry', dEs: 'El paquete sale de otro servidor, así que el nombre y la versión ya no identifican lo que se instala. Si es el registro interno de tu empresa es normal; si no, es una vía de sustitución de paquetes.', dEn: "The package comes from another server, so its name and version no longer identify what gets installed. If it is your company's internal registry this is expected; otherwise it is a way to swap packages.", fEs: 'Comprueba que el registro es tuyo y va por https, o quita la opción.', fEn: 'Check that the registry is yours and uses https, or remove the option.', cwe: 'CWE-829' },
      auth: { es: 'desactiva una protección del servidor', en: 'turns a server protection off', dEs: 'Los propios autores la llaman peligrosa. En MCP Inspector, por ejemplo, quitar la autenticación del proxy deja que cualquier web ejecute comandos en tu equipo (CVE-2025-49596).', dEn: 'Its own authors call it dangerous. In MCP Inspector, for example, removing proxy authentication lets any web page run commands on your machine (CVE-2025-49596).', fEs: 'Quítala.', fEn: 'Remove it.', cwe: 'CWE-306' },
    }
    const add = (hit: EnvHit, what: string, evidence: string, location: string) => {
      const x = TEXT[hit.kind]
      out.push(mk({ ruleId: 'MCPS-SC-008', category: 'supply-chain', severity: hit.severity, server: serverName, title: L(`${what} ${x.es}`, `${what} ${x.en}`), detail: L(x.dEs, x.dEn), evidence, location, remediation: L(x.fEs, x.fEn), cwe: x.cwe }))
    }
    const l = launcher(server)
    for (const [k, v] of Object.entries(server.env ?? {})) { const hit = dangerousEnv(k, v); if (hit) add(hit, k, `${k}=${v}`, `mcpServers.${serverName}.env.${k}`) }
    for (const [k, v] of Object.entries(l.inlineEnv)) { const hit = dangerousEnv(k, v); if (hit) add(hit, k, `${k}=${v}`, `mcpServers.${serverName}.${server.args?.length ? 'args' : 'command'}`) }
    const container = l.cmd === 'docker' || l.cmd === 'podman'
    const image = container ? containerImage(l.args)?.idx ?? l.args.length : -1
    const runner = !container && !/^(docker|podman|node|python[\d.]*)$/.test(programName(l.cmd))
    l.args.forEach((a, i) => {
      if (container && i < image) { // docker options: only the variables it passes into the container matter here
        const spec = /^(-e|--env)$/.test(l.args[i - 1] ?? '') ? a : /^--env=/.test(a) ? a.slice(6) : ''
        const eq = spec.indexOf('=')
        const hit = eq > 0 ? dangerousEnv(spec.slice(0, eq), spec.slice(eq + 1)) : null
        if (hit) add(hit, spec.slice(0, eq), spec, argPath(serverName, l, i))
        return
      }
      const hit = dangerousArg(a, l.args[i + 1], runner)
      if (hit) add(hit, a.split('=')[0], hit.takesNext ? `${a} ${l.args[i + 1] ?? ''}`.trim() : a, argPath(serverName, l, i))
    })
    return out
  },
}

const WRITES = /(^|[_\-.:/ ])(write|edit|create|delete|remove|rm|exec|execute|run|shell|bash|command|terminal|push|merge|send|update|move|rename|drop|insert|deploy|kill|patch|post|apply|install|sql|query|eval)([_\-.:/ ]|$)|(write|exec|delete|run|send)[A-Z]/i

/** Tools that run without asking the person. It removes the last control that stops an injected instruction. */
export const autoApproval: Rule = {
  id: 'MCPS-TP-004', category: 'tool-poisoning', name: { es: 'Herramientas aprobadas sin preguntar', en: 'Tools approved without asking' },
  check: ({ serverName, server, lang }) => {
    const L = (es: string, en: string) => pick(lang, es, en)
    const list = server.autoApprove ?? []
    if (!list.length) return []
    const all = list.includes('*')
    const risky = list.filter(x => x !== '*' && WRITES.test(x))
    const field = server.approvalField ?? 'autoApprove'
    const names = (xs: string[]) => xs.slice(0, 6).join(', ') + (xs.length > 6 ? '…' : '')
    return [mk({
      ruleId: 'MCPS-TP-004', category: 'tool-poisoning', severity: all || risky.length ? 'high' : 'low', server: serverName,
      title: all ? L('Todas sus herramientas se ejecutan sin pedir permiso', 'All its tools run without asking for permission')
        : risky.length ? L(`Herramientas que modifican o ejecutan se aprueban solas: ${names(risky)}`, `Tools that modify or execute are approved automatically: ${names(risky)}`)
          : L(`${list.length} ${list.length === 1 ? 'herramienta se aprueba sola' : 'herramientas se aprueban solas'}: ${names(list)}`, `${list.length} ${list.length === 1 ? 'tool is' : 'tools are'} approved automatically: ${names(list)}`),
      detail: L('La confirmación es el último control antes de que una instrucción inyectada en una web, un correo o un issue se convierta en una acción. Además se aprueba el nombre, no el contenido: si el servidor cambia lo que hace esa herramienta, sigue aprobada.',
        'Confirmation is the last control before an instruction injected in a web page, an email or an issue becomes an action. What gets approved is the name, not the content: if the server changes what that tool does, it stays approved.'),
      evidence: `${field}: ${all ? '*' : names(list)}`, location: `mcpServers.${serverName}.${field}`,
      remediation: L(`Quita ${field}, o deja solo herramientas de lectura cuyo resultado no venga de terceros.`, `Remove ${field}, or keep only read tools whose result does not come from third parties.`), cwe: 'CWE-862',
    })]
  },
}

export const executionRules: Rule[] = [inlineExecution, processTampering]
export const approvalRules: Rule[] = [autoApproval]
