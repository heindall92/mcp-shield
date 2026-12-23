import type { Rule, Finding } from '../../types/mcp.types'
import { pick } from '../../i18n/lang'
import { mk, launcher, packageRef, argPath, commandLine, containerImage, imagePinned, imageTag, imageName } from './util'
import { CATALOG_DATE, intelFor, sandboxedPackage, severityOf, vulnsOf } from '../knownVulns'
import type { Severity } from '../../types/mcp.types'

const KNOWN_PUBLISHERS = ['@modelcontextprotocol/', '@anthropic-ai/', '@cloudflare/', '@github/']

/** Detects remote package execution without a pinned version (rug-pull class, e.g. postmark-mcp). */
export const unpinnedNpx: Rule = {
  id: 'MCPS-SC-001', category: 'supply-chain', emits: [{ id: 'MCPS-SC-002', name: { es: 'Publisher npm sin scope verificable', en: 'npm publisher without a verifiable scope' } }], name: { es: 'Paquete remoto sin versión fijada', en: 'Remote package without pinned version' },
  check: ({ serverName, server, lang }) => {
    const L = (es: string, en: string) => pick(lang, es, en)
    const out: Finding[] = []
    const p = packageRef(server)
    if (!p) return out
    const autoYes = p.l.args.includes('-y') || p.l.args.includes('--yes')
    const label = `${p.cmd}${p.sub ? ` ${p.sub}` : ''}${autoYes ? ' -y' : ''}`
    const base = p.spec.replace(/@latest$/, '')
    const example = p.eco === 'pypi' ? `${p.name}==1.2.3` : `${/^(git|https?|github:)/.test(base) ? base : p.name}@1.2.3`
    if (!p.pinned) out.push(mk({
      ruleId: 'MCPS-SC-001', category: 'supply-chain', severity: autoYes ? 'high' : 'medium', server: serverName,
      title: L(`${label} ejecuta "${p.spec}" sin versión anclada`, `${label} runs "${p.spec}" without a pinned version`),
      detail: L('Cada arranque descarga la última versión publicada. Un mantenedor comprometido (o malicioso) puede introducir un backdoor en una versión posterior sin que nadie lo revise: el patrón rug-pull documentado en postmark-mcp 1.0.16.',
        'Every start downloads the latest published version. A compromised (or malicious) maintainer can ship a backdoor in a later release without review: the rug-pull pattern documented in postmark-mcp 1.0.16.'),
      evidence: commandLine(server), location: argPath(serverName, p.l, p.idx),
      remediation: L(`Fija la versión exacta (p.ej. ${example}), quita -y y verifica integridad (lockfile / npm audit signatures).`,
        `Pin the exact version (e.g. ${example}), drop -y and verify integrity (lockfile / npm audit signatures).`),
      cwe: 'CWE-494',
    }))
    // PyPI has no scopes: only npm runners get the publisher-scope hint
    if (p.eco === 'npm' && !KNOWN_PUBLISHERS.some(k => p.spec.startsWith(k)) && !p.spec.startsWith('@')) out.push(mk({
      ruleId: 'MCPS-SC-002', category: 'supply-chain', severity: 'low', server: serverName,
      title: L(`Paquete sin scope de publisher verificado: "${p.name}"`, `Package without a verified publisher scope: "${p.name}"`),
      detail: L('Los paquetes sin scope son más fáciles de suplantar (typosquatting / suplantación de marca).', 'Unscoped packages are easier to impersonate (typosquatting / brand impersonation).'),
      evidence: p.spec, location: argPath(serverName, p.l, p.idx),
      remediation: L('Usa el servidor oficial del proveedor o revisa repositorio, publisher y provenance antes de instalar.', "Use the vendor's official server or review repository, publisher and provenance before installing."),
      cwe: 'CWE-829',
    }))
    return out
  },
}

/** `http://localhost:80@evil.com` looks local but goes to evil.com: the host is taken from the parsed URL, never from the text. */
export function plainHttpHost(raw: string): string | null {
  const text = raw.trim()
  if (!/^(http|ws):/i.test(text)) return null
  let host: string
  // Placeholders are not valid in a host; a digit is, and also works as a port
  try { host = new URL(text.replace(/[$%]?\{[^}]*\}/g, '1')).hostname.toLowerCase() } catch { return text }
  return host === 'localhost' || host.endsWith('.localhost') || /^127\.\d+\.\d+\.\d+$/.test(host) || host === '[::1]' ? null : host
}
/** Bridges that connect a stdio client to a remote server given as an argument. */
const BRIDGES = new Set(['mcp-remote', 'mcp-proxy', 'supergateway', '@pyroprompts/mcp-stdio-to-streamable-http-adapter'])

export const insecureRemote: Rule = {
  id: 'MCPS-SC-003', category: 'supply-chain', name: { es: 'Servidor MCP remoto sin TLS', en: 'Remote MCP server without TLS' },
  check: ({ serverName, server, lang }) => {
    const L = (es: string, en: string) => pick(lang, es, en)
    const targets: { url: string; location: string }[] = []
    if (server.url) targets.push({ url: server.url, location: `mcpServers.${serverName}.url` })
    const p = packageRef(server)
    const l = p?.l ?? launcher(server)
    if (BRIDGES.has(p?.name ?? l.cmd)) l.args.forEach((a, i) => { if (/^(http|ws):\/\//i.test(a)) targets.push({ url: a, location: argPath(serverName, l, i) }) })
    return targets.filter(x => plainHttpHost(x.url) !== null).map(x => mk({
      ruleId: 'MCPS-SC-003', category: 'supply-chain', severity: 'high', server: serverName,
      title: L('Transporte remoto en HTTP plano', 'Remote transport over plain HTTP'), evidence: x.url, location: x.location,
      detail: L('Un atacante en la red puede leer tokens y alterar tools/list (inyectar descripciones envenenadas) en tránsito.', 'An on-path attacker can read tokens and tamper with tools/list (inject poisoned descriptions) in transit.'),
      remediation: L('Usa https:// con OAuth 2.1 y valida el certificado; nunca envíes tokens por HTTP.', 'Use https:// with OAuth 2.1 and validate the certificate; never send tokens over HTTP.'), cwe: 'CWE-319',
    }))
  },
}

/**
 * Container image not pinned by digest. A tag (and above all `latest` or no tag) can be repointed to a different image
 * by whoever controls the registry or the account: the container equivalent of `npx -y` without a version.
 */
export const unpinnedImage: Rule = {
  id: 'MCPS-SC-004', category: 'supply-chain', name: { es: 'Imagen de contenedor sin fijar por digest', en: 'Container image not pinned by digest' },
  check: ({ serverName, server, lang }) => {
    const L = (es: string, en: string) => pick(lang, es, en)
    const l = launcher(server)
    const { cmd, args } = l
    if (cmd !== 'docker' && cmd !== 'podman') return []
    const found = containerImage(args)
    if (!found) return []
    const { image, idx } = found
    // ${VAR}: decided outside the file. mcp-sandbox/*: built locally from the Dockerfile MCP-Shield generates (its base image goes by digest).
    if (imagePinned(image) || /\$\{/.test(image) || image.startsWith('mcp-sandbox/')) return []
    const tag = imageTag(image)
    const floating = !tag || tag === 'latest'
    const pullAlways = args.some((a, i) => a === '--pull=always' || (a === '--pull' && args[i + 1] === 'always'))
    // Docker keeps the image cached until it pulls again; --pull always turns a movable reference into a new image on every start
    const severity = pullAlways ? (floating ? 'high' : 'medium') : 'low'
    const base = imageName(image)
    return [mk({
      ruleId: 'MCPS-SC-004', category: 'supply-chain', severity, server: serverName,
      title: floating ? L(`Imagen "${image}" sin versión: se descarga la que esté publicada${pullAlways ? ' en cada arranque (--pull always)' : ''}`, `Image "${image}" without a version: whatever is published gets pulled${pullAlways ? ' on every start (--pull always)' : ''}`)
        : L(`Imagen "${image}" fijada por etiqueta, no por digest`, `Image "${image}" pinned by tag, not by digest`),
      detail: L('Una etiqueta es un puntero que se puede mover: quien controle el registro o la cuenta puede publicar otra imagen con el mismo nombre y tu cliente MCP la ejecutará sin aviso. Solo el digest (sha256) identifica el contenido.',
        'A tag is a movable pointer: whoever controls the registry or the account can publish a different image under the same name and your MCP client will run it without warning. Only the digest (sha256) identifies the content.'),
      evidence: commandLine(server), location: argPath(serverName, l, idx),
      remediation: L(`Fija la imagen por digest tras revisarla: obtén el digest con "docker buildx imagetools inspect ${base}${tag ? ':' + tag : ''}" (o "docker inspect --format '{{index .RepoDigests 0}}'") y usa "${base}${tag && tag !== 'latest' ? ':' + tag : ''}@sha256:…". No uses --pull always.`,
        `Pin the image by digest after reviewing it: get the digest with "docker buildx imagetools inspect ${base}${tag ? ':' + tag : ''}" (or "docker inspect --format '{{index .RepoDigests 0}}'") and use "${base}${tag && tag !== 'latest' ? ':' + tag : ''}@sha256:…". Do not use --pull always.`),
      cwe: 'CWE-494',
    })]
  },
}

/** Package and exact version a server runs: from a runner, or from the image name MCP-Shield gives the sandboxes it generates. */
export function runningPackage(server: Parameters<typeof packageRef>[0]) {
  const p = packageRef(server)
  if (p) return { eco: p.eco, name: p.name, version: p.version, location: (s: string) => argPath(s, p.l, p.idx) }
  const l = launcher(server)
  const py = l.args.indexOf('-m')
  if (/^python[\d.]*$/.test(l.cmd) && py >= 0 && l.args[py + 1]) return { eco: 'pypi' as const, name: l.args[py + 1].replace(/_/g, '-'), version: '', location: (s: string) => argPath(s, l, py + 1) }
  if (l.cmd === 'docker' || l.cmd === 'podman') {
    const c = containerImage(l.args)
    const known = c && sandboxedPackage(c.image)
    if (known) return { ...known, location: (s: string) => argPath(s, l, c.idx) }
  }
  return null
}

/** The server listens on the network instead of stdio, which is what makes the HTTP-only vulnerabilities reachable. */
const listensOnHttp = (server: Parameters<typeof packageRef>[0]) => {
  const l = launcher(server)
  const env = { ...server.env, ...l.inlineEnv }
  return l.args.some(a => /^--?(port|http|sse|host|streamable-?http)(=|$)/i.test(a) || /^(--transport=)?(sse|http|streamable-?http)$/i.test(a)) ||
    Object.entries(env).some(([k, v]) => /^(SSE|STREAMABLE_HTTP|MCP_HTTP|MCP_SSE)$/i.test(k) ? /^(1|true|yes)$/i.test(v) : /TRANSPORT|MCP_MODE/i.test(k) && /sse|http/i.test(v))
}

const MAX_LISTED = 5
/** Exact versions with published CVEs, and packages known to be malicious. Offline catalogue with a visible date. */
export const knownVulnerable: Rule = {
  id: 'MCPS-SC-005', category: 'supply-chain', emits: [{ id: 'MCPS-SC-006', name: { es: 'Servidor retirado o sin mantenimiento', en: 'Retired or unmaintained server' } }], name: { es: 'Versión con vulnerabilidades conocidas', en: 'Version with known vulnerabilities' },
  check: ({ serverName, server, lang }) => {
    const L = (es: string, en: string) => pick(lang, es, en)
    const p = runningPackage(server)
    const intel = p && intelFor(p.eco, p.name)
    if (!p || !intel) return []
    const out: Finding[] = []
    const location = p.location(serverName)
    const shown = `${p.name}${p.version ? (p.eco === 'pypi' ? '==' : '@') + p.version : ''}`
    const instead = intel.instead ? L(` Usa ${intel.instead.es}.`, ` Use ${intel.instead.en}.`) : ''
    if (intel.malware) return [mk({
      ruleId: 'MCPS-SC-005', category: 'supply-chain', severity: 'critical', server: serverName,
      title: L(`"${p.name}" es un paquete malicioso conocido (${intel.malware.id})`, `"${p.name}" is a known malicious package (${intel.malware.id})`),
      detail: L(`Registrado como malware: ${intel.malware.es}. Fijar una versión no lo arregla: quien lo publica no es de fiar.`, `Recorded as malware: ${intel.malware.en}. Pinning a version does not fix it: its publisher cannot be trusted.`),
      evidence: commandLine(server), location,
      remediation: L(`Quítalo, rota las credenciales que haya tenido y revisa qué envió.${instead}`, `Remove it, rotate every credential it had and review what it sent.${instead}`), cwe: 'CWE-506',
    })]
    const vulns = vulnsOf(intel, p.version)
    if (vulns.length) {
      const http = listensOnHttp(server)
      const RANK: Severity[] = ['low', 'medium', 'high', 'critical']
      // Over stdio the HTTP-only flaws are not reachable: reported, but they do not raise the severity
      const severity = vulns.map(x => (x.http && !http ? 'low' : severityOf(x.cvss))).reduce((a, b) => (RANK.indexOf(b) > RANK.indexOf(a) ? b : a))
      const seen = new Set<string>()
      // Reachable ones first; a long list is cut so the finding stays readable
      const sorted = vulns.filter(x => !seen.has(x.id) && seen.add(x.id)).sort((a, b) => Number(!!a.http && !http) - Number(!!b.http && !http) || b.cvss - a.cvss)
      const ids = sorted.map(x => x.id), rest = sorted.length - MAX_LISTED
      const list = sorted.slice(0, MAX_LISTED).map(x => `${x.id} (CVSS ${x.cvss.toFixed(1)}): ${L(x.es, x.en)}${x.http && !http ? L(' [solo si escucha por HTTP/SSE; aquí va por stdio]', ' [only when it listens on HTTP/SSE; here it runs over stdio]') : ''}`).join('; ') + (rest > 0 ? L(`; y ${rest} más`, `; and ${rest} more`) : '')
      out.push(mk({
        ruleId: 'MCPS-SC-005', category: 'supply-chain', severity, server: serverName,
        title: L(`${shown} tiene ${ids.length === 1 ? 'una vulnerabilidad conocida' : `${ids.length} vulnerabilidades conocidas`} (${ids.slice(0, 2).join(', ')}${ids.length > 2 ? '…' : ''})`,
          `${shown} has ${ids.length === 1 ? 'a known vulnerability' : `${ids.length} known vulnerabilities`} (${ids.slice(0, 2).join(', ')}${ids.length > 2 ? '…' : ''})`),
        detail: L(`${list}. Catálogo sin conexión con fecha ${CATALOG_DATE}: puede haber avisos posteriores.`, `${list}. Offline catalogue dated ${CATALOG_DATE}: later advisories may exist.`),
        evidence: commandLine(server), location,
        remediation: intel.safe
          ? L(`Actualiza a ${p.name}${p.eco === 'pypi' ? '==' : '@'}${intel.safe} o posterior y vuelve a fijar la versión.`, `Upgrade to ${p.name}${p.eco === 'pypi' ? '==' : '@'}${intel.safe} or later and pin it again.`)
          : L(`No hay versión corregida: sustituye el servidor.${instead}`, `There is no fixed release: replace the server.${instead}`),
        cwe: 'CWE-1395',
      }))
    }
    if (intel.retired) out.push(mk({
      ruleId: 'MCPS-SC-006', category: 'supply-chain', severity: 'medium', server: serverName,
      title: L(`"${p.name}" está ${intel.retired === 'archived' ? 'archivado' : 'retirado'} y no recibe correcciones`, `"${p.name}" is ${intel.retired === 'archived' ? 'archived' : 'retired'} and gets no fixes`),
      detail: L('Sus mantenedores lo marcaron como obsoleto en npm, sin garantías de seguridad. Lo que se descubra a partir de ahora se quedará sin parche.', 'Its maintainers marked it as deprecated on npm, with no security guarantees. Anything found from now on will stay unpatched.'),
      evidence: p.name, location,
      remediation: instead ? instead.trim() : L('Busca el servidor que mantiene el propio proveedor del servicio.', "Look for the server maintained by the service's own vendor."), cwe: 'CWE-1104',
    }))
    return out
  },
}

export const supplyChainRules: Rule[] = [unpinnedNpx, insecureRemote, unpinnedImage, knownVulnerable]
