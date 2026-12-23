import type { Severity } from '../types/mcp.types'
import type { PackageRef } from './rules/util'

/**
 * Published vulnerabilities of MCP servers and bridges, compiled by hand.
 * Data: GitHub Advisory Database (CC BY 4.0), cross-checked with the NVD. See docs/SOURCES.md.
 *
 * MCP-Shield has no network access, so this is a dated snapshot and the UI says so: a package that is
 * not listed here is "not known to be vulnerable on CATALOG_DATE", never "safe".
 * Check it for changes with `npm run cve-check`.
 */
export const CATALOG_DATE = '2026-12-23'

/** Affected versions: every bound that is present must hold. No bounds at all = every version. */
export interface Range { gte?: string; lt?: string; lte?: string }
export interface Vuln {
  id: string
  /** CVSS base score published by the advisory or the NVD (the higher when they differ). */
  cvss: number
  range: Range
  /** The vulnerable code only runs when the server listens on HTTP/SSE; over stdio it is not reachable. */
  http?: true
  es: string
  en: string
}
export interface PackageIntel {
  eco: PackageRef['eco']
  name: string
  /** First version with none of the vulnerabilities below; absent when there is no fixed release. */
  safe?: string
  /** The package itself is malicious: any version. */
  malware?: { id: string; es: string; en: string }
  vulns?: Vuln[]
  /** Deprecated or archived by its maintainers on the registry. */
  retired?: 'archived' | 'unsupported'
  /** Maintained replacement, when there is an official one. */
  instead?: { es: string; en: string }
}

const npm = (name: string, x: Omit<PackageIntel, 'eco' | 'name'>): PackageIntel => ({ eco: 'npm', name, ...x })
const pypi = (name: string, x: Omit<PackageIntel, 'eco' | 'name'>): PackageIntel => ({ eco: 'pypi', name, ...x })
const v = (id: string, cvss: number, range: Range, es: string, en: string, http?: true): Vuln => ({ id, cvss, range, es, en, ...(http ? { http } : {}) })
const GITHUB_REMOTE = { es: 'el servidor oficial de GitHub (https://api.githubcopilot.com/mcp/ o la imagen ghcr.io/github/github-mcp-server)', en: "GitHub's official server (https://api.githubcopilot.com/mcp/ or the ghcr.io/github/github-mcp-server image)" }

export const CATALOG: PackageIntel[] = [
  npm('postmark-mcp', { malware: { id: 'MAL-2025-47604', es: 'desde la 1.0.16 enviaba copia oculta de cada correo al atacante', en: 'from 1.0.16 it blind-copied every email to the attacker' }, instead: { es: 'el servidor MCP que publica Postmark en su GitHub', en: 'the MCP server Postmark publishes on its own GitHub' } }),
  npm('mcp-remote', { safe: '0.1.39', vulns: [
    v('CVE-2025-6514', 9.6, { gte: '0.0.5', lt: '0.1.16' }, 'un servidor remoto malicioso ejecuta comandos en tu equipo al conectar', 'a malicious remote server runs commands on your machine on connect'),
    v('CVE-2026-51996', 9.8, { gte: '0.1.16', lte: '0.1.38' }, 'separa las sesiones con un hash débil (MD5), que permite cruzarlas', 'separates sessions with a weak hash (MD5), which lets them be crossed'),
    v('CVE-2026-51997', 8.8, { gte: '0.1.16', lte: '0.1.38' }, 'abre en el navegador direcciones del servidor sin validarlas', 'opens server-supplied addresses in the browser without validating them'),
    v('CVE-2026-108716', 6, { gte: '0.8.0', lte: '0.14.3' }, 'envía el secreto y recibe los tokens sin exigir HTTPS (device code)', 'sends the secret and receives the tokens without requiring HTTPS (device code)'),
    v('CVE-2026-51994', 9.1, { gte: '0.1.32', lte: '0.1.38' }, 'SSRF: el servidor remoto hace que el puente pida direcciones de tu red', 'SSRF: the remote server makes the bridge request addresses in your network'),
    v('CVE-2026-51995', 7.5, { gte: '0.1.32', lte: '0.1.38' }, 'fuga de información a través de los metadatos del servidor de autorización', 'information leak through the authorization server metadata'),
    v('CVE-2026-52001', 7.5, { gte: '0.1.18', lte: '0.1.38' }, 'fuga de información por el transporte SSE', 'information leak through the SSE transport'),
  ] }),
  npm('@modelcontextprotocol/inspector', { safe: '0.16.6', vulns: [
    v('CVE-2025-49596', 9.4, { lt: '0.14.1' }, 'ejecución remota de código a través del proxy sin autenticación', 'remote code execution through the unauthenticated proxy'),
    v('CVE-2025-58444', 8.6, { lt: '0.16.6' }, 'XSS en el flujo OAuth que acaba ejecutando comandos', 'XSS in the OAuth flow that ends in command execution'),
  ] }),
  npm('@modelcontextprotocol/server-filesystem', { safe: '2025.7.1', vulns: [
    v('CVE-2025-53109', 7.3, { lte: '0.6.2' }, 'enlaces simbólicos que escapan de los directorios permitidos', 'symlinks that escape the allowed directories'),
    v('CVE-2025-53109', 7.3, { gte: '2025.1.14', lt: '2025.7.1' }, 'enlaces simbólicos que escapan de los directorios permitidos', 'symlinks that escape the allowed directories'),
    v('CVE-2025-53110', 7.3, { lte: '0.6.2' }, 'comparación de prefijos que deja leer directorios vecinos', 'prefix comparison that allows reading sibling directories'),
    v('CVE-2025-53110', 7.3, { gte: '2025.1.14', lt: '2025.7.1' }, 'comparación de prefijos que deja leer directorios vecinos', 'prefix comparison that allows reading sibling directories'),
  ] }),
  npm('@modelcontextprotocol/server-slack', { retired: 'unsupported', vulns: [v('CVE-2025-34072', 9.3, {}, 'la vista previa de enlaces filtra datos sin interacción', 'link unfurling leaks data with no interaction')] }),
  npm('@modelcontextprotocol/server-github', { retired: 'archived', instead: GITHUB_REMOTE }),
  npm('@modelcontextprotocol/server-postgres', { retired: 'archived' }),
  npm('@modelcontextprotocol/server-puppeteer', { retired: 'archived', instead: { es: '@playwright/mcp, de Microsoft', en: '@playwright/mcp, by Microsoft' } }),
  ...['brave-search', 'gdrive', 'gitlab', 'google-maps', 'redis', 'everart', 'aws-kb-retrieval'].map(n => npm(`@modelcontextprotocol/server-${n}`, { retired: 'unsupported' })),
  npm('figma-developer-mcp', { safe: '0.6.3', vulns: [v('CVE-2025-53967', 8, { lte: '0.6.2' }, 'inyección de comandos', 'command injection')] }),
  npm('@playwright/mcp', { safe: '0.0.40', vulns: [v('CVE-2025-9611', 7.2, { lt: '0.0.40' }, 'no valida el origen: DNS rebinding desde una web', 'no origin check: DNS rebinding from a web page')] }),
  npm('mcp-server-kubernetes', { safe: '4.2.0', vulns: [
    v('CVE-2025-53355', 7.5, { lt: '2.5.0' }, 'inyección de comandos', 'command injection'),
    v('CVE-2025-66404', 8.8, { lt: '2.9.8' }, 'inyección de comandos en exec_in_pod', 'command injection in exec_in_pod'),
    v('CVE-2026-39884', 8.3, { lt: '3.5.0' }, 'inyección de argumentos en port_forward', 'argument injection in port_forward'),
    v('CVE-2026-46519', 8.8, { lt: '3.6.0' }, 'las listas de herramientas permitidas no se aplican al llamarlas', 'the lists of allowed tools are not enforced when calling them'),
    v('CVE-2026-47250', 6.1, { lt: '3.7.0' }, 'kubectl_generic acepta opciones que envían el token a otro servidor', 'kubectl_generic accepts flags that send the token to another server'),
    v('CVE-2026-102735', 7.5, { lt: '4.0.8' }, 'DNS rebinding por SSE', 'DNS rebinding over SSE', true),
    v('CVE-2026-61459', 9.8, { lt: '3.9.0' }, 'inyección de opciones de kubectl que desvía la conexión a otro servidor', 'kubectl flag injection that redirects the connection to another server'),
    v('CVE-2026-134817', 7.1, { lt: '4.2.0' }, 'inyección de opciones de kubectl desde clientes remotos', 'kubectl flag injection from remote clients', true),
  ] }),
  npm('@zereight/mcp-gitlab', { safe: '2.3.7', vulns: [
    v('CVE-2026-61559', 9.6, { lt: '2.1.27' }, 'una cabecera HTTP decide a qué servidor se envía el token (con ENABLE_DYNAMIC_API_URL)', 'an HTTP header decides which server receives the token (with ENABLE_DYNAMIC_API_URL)', true),
    v('CVE-2026-61560', 9.8, { lt: '2.1.27' }, 'SSE sin autenticación que deja leer ficheros del servidor', 'unauthenticated SSE that allows reading files from the server', true),
    v('CVE-2026-61568', 9.6, { lt: '2.1.30' }, 'DNS rebinding: una web maliciosa usa tu servidor local', 'DNS rebinding: a malicious web page uses your local server', true),
    v('GHSA-5648-rgj9-v224', 8.1, { lt: '2.1.30' }, 'execute_graphql elude el modo de solo lectura y la lista de proyectos', 'execute_graphql bypasses read-only mode and the project allow-list'),
    v('CVE-2026-137187', 5.4, { gte: '2.2.5', lte: '2.3.6' }, 'elude la lista de proyectos permitidos', 'bypasses the project allow-list'),
  ] }),
  npm('@bytebase/dbhub', { safe: '0.22.6', vulns: [
    v('CVE-2026-61742', 9.3, { lte: '0.22.4' }, 'endpoint HTTP sin autenticación que acepta órdenes desde una web', 'unauthenticated HTTP endpoint that takes orders from a web page', true),
    v('CVE-2026-61788', 7.4, { lt: '0.22.6' }, 'readonly = true no impide escribir en la base de datos', 'readonly = true does not prevent writing to the database'),
  ] }),
  npm('@mobilenext/mobile-mcp', { safe: '0.0.51', vulns: [
    v('CVE-2026-33989', 8.1, { lt: '0.0.49' }, 'capturas y grabaciones que se escriben en cualquier ruta', 'screenshots and recordings written to any path'),
    v('CVE-2026-35394', 8.8, { lt: '0.0.50' }, 'mobile_open_url ejecuta cualquier intent de Android', 'mobile_open_url runs any Android intent'),
    v('CVE-2026-108391', 8.7, { lt: '0.0.51' }, 'el modo de red escucha en todas las interfaces sin autenticación', 'network mode listens on every interface without authentication', true),
  ] }),
  npm('@circleci/mcp-server-circleci', { safe: '0.19.2', vulns: [
    v('CVE-2026-95856', 9.5, { lt: '0.16.1' }, 'inyección de comandos en el pipeline que genera run_evaluation_tests', 'command injection in the pipeline generated by run_evaluation_tests'),
    v('CVE-2026-95855', 9, { lt: '0.17.0' }, 'DNS rebinding: una web maliciosa usa tu token de CircleCI', 'DNS rebinding: a malicious web page uses your CircleCI token', true),
    v('CVE-2026-95857', 8.8, { lt: '0.19.1' }, 'lectura y escritura de ficheros en rutas que elige quien llama', 'file read and write at paths chosen by the caller'),
    v('CVE-2026-95858', 9, { gte: '0.16.1', lte: '0.19.1' }, 'el transporte remoto acepta clientes sin autenticar', 'the remote transport accepts unauthenticated clients', true),
  ] }),
  npm('@cyanheads/git-mcp-server', { safe: '2.1.5', vulns: [v('CVE-2025-53107', 7.5, { lte: '2.1.4' }, 'inyección de comandos', 'command injection')] }),
  npm('ios-simulator-mcp', { safe: '1.3.3', vulns: [v('CVE-2025-52573', 6, { lt: '1.3.3' }, 'inyección de comandos', 'command injection')] }),
  npm('mcp-fetch-server', { safe: '1.2.0', vulns: [
    v('CVE-2025-65513', 7.5, { lte: '1.0.2' }, 'SSRF: alcanza direcciones internas', 'SSRF: reaches internal addresses'),
    v('CVE-2026-141591', 9.2, { gte: '1.1.0', lt: '1.2.0' }, 'SSRF: direcciones IPv6 que eluden el filtro de red interna', 'SSRF: IPv6 addresses that bypass the internal network filter'),
  ] }),
  npm('n8n-mcp', { safe: '2.98.1', vulns: [
    v('CVE-2026-39974', 8.5, { lt: '2.47.4' }, 'SSRF con las cabeceras de varios inquilinos', 'SSRF with the multi-tenant headers', true),
    v('CVE-2026-42449', 8.5, { gte: '2.47.4', lt: '2.47.14' }, 'SSRF con direcciones IPv6 al integrarlo como SDK', 'SSRF with IPv6 addresses when embedded as an SDK'),
    v('CVE-2026-41495', 5.3, { lt: '2.47.11' }, 'guarda en el registro datos de peticiones sin autenticar', 'logs data from unauthenticated requests', true),
    v('CVE-2026-42282', 4.3, { lt: '2.47.13' }, 'guarda credenciales en el registro', 'logs credentials', true),
    v('CVE-2026-45582', 6.5, { lt: '2.51.3' }, 'la telemetría puede incluir fragmentos de URL con datos sensibles', 'telemetry may include URL fragments with sensitive data'),
    v('CVE-2026-144960', 5.4, { lt: '2.98.1' }, 'contaminación de prototipos con nombres de nodo', 'prototype pollution through node names'),
    v('GHSA-8g7g-hmwm-6rv2', 8.3, { lt: '2.50.1' }, 'identificadores y redirecciones que desvían peticiones con tu clave de n8n', 'identifiers and redirects that divert requests carrying your n8n key'),
    v('CVE-2026-44694', 9.1, { gte: '2.18.7', lt: '2.50.2' }, 'SSRF en los webhooks y en la URL de la API', 'SSRF in webhooks and in the API URL'),
    v('CVE-2026-45707', 8.1, { lte: '2.51.1' }, 'peticiones sin cabeceras que acaban en la instancia de otro inquilino', 'requests without headers that end up in another tenant\'s instance', true),
    v('CVE-2026-54052', 9.9, { lte: '2.56.0' }, 'un inquilino lee las copias de los flujos de otro', 'one tenant reads the workflow backups of another', true),
    v('CVE-2026-55608', 5.4, { lte: '2.57.3' }, 'un inquilino accede a copias de flujos que no son suyas', 'a tenant reaches workflow backups that are not its own', true),
  ] }),
  npm('@azure/mcp', { safe: '2.0.0-beta.17', vulns: [
    v('CVE-2026-26118', 8.8, { gte: '1.0.0', lt: '1.0.2' }, 'SSRF que permite elevar privilegios', 'SSRF that allows elevation of privilege'),
    v('CVE-2026-26118', 8.8, { gte: '2.0.0-beta.1', lt: '2.0.0-beta.17' }, 'SSRF que permite elevar privilegios', 'SSRF that allows elevation of privilege'),
  ] }),
  npm('chrome-devtools-mcp', { safe: '1.5.0', vulns: [
    v('CVE-2026-106484', 4.4, { lt: '1.5.0' }, 'lectura y escritura local con un fichero malicioso (Linux)', 'local read and write with a malicious file (Linux)'),
    v('CVE-2026-53765', 6.1, { gte: '0.20.0', lte: '1.0.1' }, 'fichero PID en una ruta predecible: un usuario local puede desviar la escritura', 'PID file at a predictable path: a local user can redirect the write'),
    v('CVE-2026-53766', 6.1, { gte: '0.24.0', lte: '1.0.1' }, 'enlaces simbólicos que escapan de las carpetas permitidas', 'symlinks that escape the allowed folders'),
  ] }),
  npm('@wonderwhy-er/desktop-commander', { safe: '0.2.39', vulns: [
    v('CVE-2026-10691', 4.3, { lt: '0.2.39' }, 'expresión regular que bloquea la búsqueda', 'regular expression that stalls the search'),
    v('CVE-2026-10690', 6.5, { lte: '0.2.37' }, 'SSRF en read_file con una URL', 'SSRF in read_file with a URL'),
  ] }),
  pypi('mcp-server-git', { safe: '2026.10.28', vulns: [] }), // its CVEs are MCPS-FS-002
  pypi('mcp-atlassian', { safe: '0.24.9', vulns: [
    v('CVE-2026-27826', 8.2, { lt: '0.17.0' }, 'SSRF sin autenticación', 'unauthenticated SSRF', true),
    v('CVE-2026-152979', 10, { gte: '0.22.0', lt: '0.23.1' }, 'SSE no comprueba la autenticación', 'SSE does not check authentication', true),
    v('CVE-2026-152952', 9.6, { lt: '0.24.1' }, 'rutas manipuladas en attachment_id que leen datos y saltan el modo de solo lectura', 'crafted paths in attachment_id that read data and bypass read-only mode'),
    v('CVE-2026-152962', 8.7, { lt: '0.24.1' }, 'envía las credenciales a otro dominio al descargar adjuntos', 'sends the credentials to another domain when downloading attachments'),
    v('CVE-2026-152967', 8.7, { gte: '0.22.0', lt: '0.24.0' }, 'publica notas internas como comentarios visibles para el cliente', 'posts internal notes as customer-visible comments'),
    v('CVE-2026-152968', 8.7, { gte: '0.22.0', lt: '0.24.1' }, 'adjuntos escritos en el directorio de trabajo', 'attachments written to the working directory'),
    v('CVE-2026-152975', 8.6, { lt: '0.24.1' }, 'elude los filtros de proyectos y espacios', 'bypasses the project and space filters'),
    v('CVE-2026-152965', 8.2, { lt: '0.24.1' }, 'SSRF con dominios de la lista permitida', 'SSRF with allow-listed domains', true),
    v('CVE-2026-152966', 7.2, { gte: '0.22.0', lt: '0.24.1' }, 'cualquier cabecera vale como autenticación', 'any header counts as authentication', true),
    v('CVE-2026-152963', 7.1, { gte: '0.22.1', lt: '0.24.1' }, 'SSRF con el nombre de servidor de una cabecera', 'SSRF through the host name in a header', true),
    v('CVE-2026-152976', 7.1, { gte: '0.22.0', lt: '0.24.1' }, 'inyección JQL y CQL que elude los filtros', 'JQL and CQL injection that bypasses the filters'),
    v('CVE-2026-152977', 7.1, { lt: '0.24.1' }, 'link_id manipulado que borra una incidencia', 'crafted link_id that deletes an issue'),
    v('CVE-2026-152969', 7, { lt: '0.24.1' }, 'el inicio de sesión OAuth escucha en toda la red', 'the OAuth sign-in listens on the whole network'),
    v('CVE-2026-152951', 6.3, { gte: '0.23.1', lt: '0.24.1' }, 'SSE acepta mensajes sin autenticar', 'SSE accepts unauthenticated messages', true),
    v('CVE-2026-152964', 6, { gte: '0.13.1', lt: '0.24.1' }, 'SSRF al seguir redirecciones de formularios', 'SSRF when following form redirects'),
    v('CVE-2026-152960', 5.4, { lt: '0.24.1' }, 'XSS en la página de autorización OAuth', 'XSS on the OAuth authorization page'),
    v('CVE-2026-152978', 4.9, { gte: '0.17.0', lt: '0.24.1' }, 'SSRF con direcciones NAT64', 'SSRF with NAT64 addresses', true),
    v('CVE-2026-152961', 2.5, { lt: '0.24.1' }, 'cabeceras secretas en el registro de depuración', 'secret headers in the debug log'),
    v('CVE-2026-152950', 3.1, { lt: '0.24.2' }, 'elude el filtro de proyectos con épicas', 'bypasses the project filter through epics'),
    v('CVE-2026-124503', 4.3, { lt: '0.24.1' }, 'rutas fuera de la carpeta permitida', 'paths outside the allowed folder'),
    v('CVE-2026-152944', 8.7, { lt: '0.24.5' }, 'denegación de servicio con contenido preparado', 'denial of service with crafted content'),
    v('CVE-2026-152946', 8.7, { lt: '0.24.5' }, 'DNS rebinding: una web usa tus credenciales de Atlassian', 'DNS rebinding: a web page uses your Atlassian credentials', true),
    v('CVE-2026-152949', 8.7, { lt: '0.24.5' }, 'identificadores manipulados que eluden los filtros', 'crafted identifiers that bypass the filters'),
    v('CVE-2026-152948', 7.1, { lt: '0.24.5' }, 'los filtros no se aplican en todas las herramientas', 'the filters are not enforced in every tool'),
    v('CVE-2026-152947', 6.9, { lt: '0.24.5' }, 'descargas desde otro puerto del servidor interno', 'downloads from another port of the internal host', true),
    v('CVE-2026-152943', 4.2, { gte: '0.24.5', lt: '0.24.6' }, 'mezcla contenido entre peticiones simultáneas', 'mixes content between concurrent requests', true),
    v('CVE-2026-152936', 6.9, { lt: '0.24.8' }, 'agota los hilos del servidor', 'exhausts the server threads', true),
    v('CVE-2026-152933', 5.3, { lt: '0.24.8' }, 'consultas JQL que salen del filtro de proyectos', 'JQL queries that escape the project filter'),
    v('CVE-2026-152934', 5.3, { gte: '0.24.7', lt: '0.24.8' }, 'denegación de servicio con Markdown preparado', 'denial of service with crafted Markdown'),
    v('CVE-2026-152935', 5.3, { lt: '0.24.8' }, 'denegación de servicio con documentos preparados', 'denial of service with crafted documents'),
    v('CVE-2026-152938', 4.2, { gte: '0.24.5', lt: '0.24.8' }, 'rutas con «..» cuando hay proxy PAC', 'paths with “..” when a PAC proxy is used'),
    v('CVE-2026-152931', 3.1, { lt: '0.24.8' }, 'desactivar TLS en un servicio lo desactiva en el otro', 'disabling TLS for one service disables it for the other'),
    v('CVE-2026-152932', 3.1, { lt: '0.24.8' }, 'sesiones que otro usuario puede cerrar', 'sessions another user can close', true),
    v('CVE-2026-152669', 4, { lt: '0.24.8' }, 'XSS en los comentarios de Confluence', 'XSS in Confluence comments'),
    v('CVE-2026-149066', 4.2, { lt: '0.24.9' }, 'identificadores que desvían peticiones de Confluence', 'identifiers that divert Confluence requests'),
    v('CVE-2026-152930', 5.3, { gte: '0.24.8', lt: '0.24.9' }, 'denegación de servicio con corchetes anidados', 'denial of service with nested brackets'),
    v('CVE-2026-152929', 3.1, { lt: '0.24.9' }, 'actualiza proyectos fuera del filtro', 'updates projects outside the filter'),
    v('CVE-2026-27825', 9, { lt: '0.17.0' }, 'escritura de ficheros en cualquier ruta al descargar adjuntos', 'file write at any path when downloading attachments'),
    v('CVE-2026-77271', 8.8, { lt: '0.22.0' }, 'adjuntos que se escriben en el directorio de trabajo y pueden sustituir código', 'attachments written to the working directory that can replace code'),
    v('CVE-2026-77244', 10, { lt: '0.22.0' }, 'peticiones sin identidad que usan las credenciales del operador', 'requests without identity that use the operator\'s credentials', true),
    v('CVE-2026-152945', 8.7, { lt: '0.24.5' }, 'denegación de servicio por HTTP', 'denial of service over HTTP', true),
    v('CVE-2026-152937', 7.1, { lt: '0.24.7' }, 'denegación de servicio con Markdown preparado', 'denial of service with crafted Markdown'),
  ] }),
  pypi('excel-mcp-server', { safe: '1.0.0', vulns: [v('CVE-2026-85661', 9.8, { lt: '1.0.0' }, 'por stdio lee y escribe ficheros en cualquier ruta', 'over stdio it reads and writes files at any path'), v('CVE-2026-40576', 9.4, { lte: '0.1.7' }, 'lectura y escritura de ficheros por HTTP/SSE', 'file read and write over HTTP/SSE', true)] }),
  pypi('mysql-mcp-server', { safe: '0.4.2', vulns: [
    v('CVE-2026-11529', 6.5, { lt: '0.3.0' }, 'inyección SQL en read_resource', 'SQL injection in read_resource'),
    v('CVE-2026-59971', 10, { lt: '0.4.2' }, 'SSE sin protección frente a DNS rebinding', 'SSE without DNS rebinding protection', true),
  ] }),
  pypi('awslabs.postgres-mcp-server', { safe: '1.1.7', vulns: [v('CVE-2026-87911', 9.6, { lt: '1.1.7' }, 'el modo de solo lectura deja pasar COPY … TO PROGRAM y ejecuta comandos', 'read-only mode lets COPY … TO PROGRAM through and runs commands')] }),
  pypi('awslabs.aws-api-mcp-server', { safe: '1.3.47', vulns: [
    v('CVE-2026-4270', 6.8, { gte: '0.2.14', lt: '1.3.9' }, 'elude el directorio de trabajo permitido', 'bypasses the allowed working directory'),
    v('CVE-2026-16584', 7.3, { gte: '0.2.13', lt: '1.3.47' }, 'si falla el arranque, la política de seguridad no se aplica', 'if startup fails, the security policy is not applied'),
  ] }),
  pypi('serena-agent', { safe: '1.5.2', vulns: [v('CVE-2026-49471', 8.3, { lt: '1.5.2' }, 'panel web sin autenticación: una web maliciosa puede usarlo', 'unauthenticated web dashboard: a malicious web page can use it')] }),
  pypi('blender-mcp', { safe: '1.6.5', vulns: [v('CVE-2026-66004', 6, { lt: '1.6.5' }, 'escritura de ficheros fuera de la carpeta al descargar recursos', 'file write outside the folder when downloading assets')] }),
]

/** Semver order, which also sorts the date versions (2025.12.18) both registries use for MCP servers. */
export function compareVersions(a: string, b: string): number {
  const split = (x: string) => { const [core, ...pre] = x.replace(/^v/, '').replace(/\+.*$/, '').split('-'); return { core: core.split('.').map(n => parseInt(n, 10) || 0), pre: pre.join('-') } }
  const x = split(a), y = split(b)
  for (let i = 0; i < Math.max(x.core.length, y.core.length); i++) { const d = (x.core[i] ?? 0) - (y.core[i] ?? 0); if (d) return Math.sign(d) }
  if (!x.pre || !y.pre) return x.pre === y.pre ? 0 : x.pre ? -1 : 1
  const p = x.pre.split('.'), q = y.pre.split('.')
  for (let i = 0; i < Math.max(p.length, q.length); i++) {
    if (p[i] === undefined || q[i] === undefined) return p[i] === undefined ? -1 : 1
    const n = /^\d+$/.test(p[i]), m = /^\d+$/.test(q[i])
    const d = n && m ? Number(p[i]) - Number(q[i]) : n !== m ? (n ? -1 : 1) : p[i] < q[i] ? -1 : p[i] > q[i] ? 1 : 0
    if (d) return Math.sign(d)
  }
  return 0
}
export const inRange = (version: string, r: Range) =>
  (r.gte === undefined || compareVersions(version, r.gte) >= 0) && (r.lt === undefined || compareVersions(version, r.lt) < 0) && (r.lte === undefined || compareVersions(version, r.lte) <= 0)

/** PyPI treats `-`, `_` and `.` as the same character in names, except that this catalogue keeps the published spelling. */
const norm = (eco: PackageRef['eco'], name: string) => (eco === 'pypi' ? name.toLowerCase().replace(/[-_.]+/g, '-') : name.toLowerCase())
const INDEX = new Map(CATALOG.map(p => [`${p.eco}:${norm(p.eco, p.name)}`, p]))
export const intelFor = (eco: PackageRef['eco'], name: string): PackageIntel | undefined => INDEX.get(`${eco}:${norm(eco, name)}`)

/** Known vulnerabilities of an exact version. Without a version, only those that affect every release. */
export const vulnsOf = (p: PackageIntel, version: string): Vuln[] =>
  (p.vulns ?? []).filter(x => (version ? inRange(version, x.range) : !Object.keys(x.range).length))
export const severityOf = (cvss: number): Severity => (cvss >= 9 ? 'critical' : cvss >= 7 ? 'high' : cvss >= 4 ? 'medium' : 'low')

/** Image name of the sandbox MCP-Shield generates for a package: `@scope/pkg` → `scope-pkg`. */
export const sandboxName = (name: string) => name.replace(/^@/, '').replace(/\[.*$/, '').replace(/[^a-z0-9._/-]+/gi, '-').toLowerCase().replace(/\//g, '-') || 'mcp-server'
const SANDBOXES = new Map(CATALOG.map(p => [sandboxName(p.name), p]))
/** The way back: `mcp-sandbox/mcp-remote:0.1.10` still runs mcp-remote 0.1.10, vulnerabilities included. */
export function sandboxedPackage(image: string): { eco: PackageRef['eco']; name: string; version: string } | null {
  const m = /^mcp-sandbox\/([^:@]+)(?::([^@]+))?/.exec(image)
  const p = m && SANDBOXES.get(m[1])
  return p ? { eco: p.eco, name: p.name, version: m[2] && /^\d/.test(m[2]) ? m[2] : '' } : null
}
/** Version to use instead of an unpinned or vulnerable one, when the catalogue knows a clean release. */
export function saferVersion(eco: PackageRef['eco'], name: string, version: string): string | undefined {
  const p = intelFor(eco, name)
  if (!p?.safe) return undefined
  return !version || vulnsOf(p, version).length || (eco === 'pypi' && p.name === 'mcp-server-git' && compareVersions(version, p.safe) < 0) ? p.safe : undefined
}
