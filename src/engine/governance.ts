import type { RuleCategory } from '../types/mcp.types'
import type { Lang } from '../i18n/lang'

/** Mapeo orientativo hallazgo → marcos (ver docs/SOURCES.md). */
export interface ControlMap { nsa: string; owasp: string; iso: string; csa: string; mcp: string }

export const frameworks = (lang: Lang) => [
  { id: 'nsa', name: 'NSA AISC — MCP Security Design Considerations', date: lang === 'en' ? 'CSI, 20 May 2026' : 'CSI, 20 may 2026', url: 'https://www.nsa.gov/Portals/75/documents/Cybersecurity/CSI_MCP_SECURITY.pdf' },
  { id: 'owasp', name: 'OWASP Top 10 for Agentic Applications 2026', date: lang === 'en' ? '9 Dec 2025' : '9 dic 2025', url: 'https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/' },
  { id: 'mcp', name: 'OWASP MCP Top 10 (beta)', date: '2025', url: 'https://owasp.org/www-project-mcp-top-10/' },
  { id: 'iso', name: lang === 'en' ? 'ISO/IEC 42001:2023 — AI management system' : 'ISO/IEC 42001:2023 — Sistema de gestión de IA', date: lang === 'en' ? 'Annex A' : 'Anexo A', url: 'https://www.iso.org/standard/42001' },
  { id: 'csa', name: 'CSA — MCP Security Resource Center', date: lang === 'en' ? 'Aug 2025' : 'ago 2025', url: 'https://labs.cloudsecurityalliance.org/mcp/' },
]

const ES: Record<RuleCategory, ControlMap> = {
  'supply-chain': { nsa: 'Verificar procedencia e integridad de servidores; aprobar cambios de capacidad', owasp: 'ASI04 · Agentic Supply Chain Vulnerabilities', iso: 'A.10 · Relaciones con terceros', csa: 'Top 10 MCP Server Risks · supply chain', mcp: 'MCP04 · Software Supply Chain Attacks & Dependency Tampering · MCP05 · Command Injection & Execution' },
  filesystem: { nsa: 'Mínimo privilegio y sandboxing de herramientas', owasp: 'ASI02 · Tool Misuse · ASI05 · Unexpected Code Execution', iso: 'A.6 · Ciclo de vida del sistema de IA', csa: 'Top 10 MCP Server Risks · permisos excesivos', mcp: 'MCP02 · Privilege Escalation via Scope Creep' },
  secrets: { nsa: 'Gestión del ciclo de vida de tokens y sesiones', owasp: 'ASI03 · Identity & Privilege Abuse', iso: 'A.7 · Datos para sistemas de IA', csa: 'Top 10 MCP Client Risks · credenciales', mcp: 'MCP01 · Token Mismanagement & Secret Exposure' },
  'tool-poisoning': { nsa: 'Validación estricta de esquemas y contexto; filtrado de salida', owasp: 'ASI01 · Agent Goal Hijack · ASI06 · Memory & Context Poisoning', iso: 'A.9 · Uso de sistemas de IA', csa: 'Top 10 MCP Server Risks · tool poisoning', mcp: 'MCP03 · Tool Poisoning · MCP06 · Prompt Injection via Contextual Payloads' },
}
const EN: Record<RuleCategory, ControlMap> = {
  'supply-chain': { nsa: 'Verify server provenance and integrity; approve capability changes', owasp: 'ASI04 · Agentic Supply Chain Vulnerabilities', iso: 'A.10 · Third-party relationships', csa: 'Top 10 MCP Server Risks · supply chain', mcp: 'MCP04 · Software Supply Chain Attacks & Dependency Tampering · MCP05 · Command Injection & Execution' },
  filesystem: { nsa: 'Least privilege and tool sandboxing', owasp: 'ASI02 · Tool Misuse · ASI05 · Unexpected Code Execution', iso: 'A.6 · AI system life cycle', csa: 'Top 10 MCP Server Risks · excessive permissions', mcp: 'MCP02 · Privilege Escalation via Scope Creep' },
  secrets: { nsa: 'Token and session lifecycle management', owasp: 'ASI03 · Identity & Privilege Abuse', iso: 'A.7 · Data for AI systems', csa: 'Top 10 MCP Client Risks · credentials', mcp: 'MCP01 · Token Mismanagement & Secret Exposure' },
  'tool-poisoning': { nsa: 'Strict schema and context validation; output filtering', owasp: 'ASI01 · Agent Goal Hijack · ASI06 · Memory & Context Poisoning', iso: 'A.9 · Use of AI systems', csa: 'Top 10 MCP Server Risks · tool poisoning', mcp: 'MCP03 · Tool Poisoning · MCP06 · Prompt Injection via Contextual Payloads' },
}
export const controlMap = (lang: Lang) => (lang === 'en' ? EN : ES)
/** Closest OWASP MCP Top 10 (2025, beta) risk of each rule; more precise than the category. */
const MCP_RISK: Record<string, string> = {
  'MCPS-SC-003': 'MCP07 · Insufficient Authentication & Authorization', 'MCPS-SC-007': 'MCP05 · Command Injection & Execution', 'MCPS-SC-008': 'MCP04 · Software Supply Chain Attacks & Dependency Tampering',
  'MCPS-SC-001': 'MCP04 · Software Supply Chain Attacks & Dependency Tampering', 'MCPS-SC-002': 'MCP04 · Software Supply Chain Attacks & Dependency Tampering', 'MCPS-SC-004': 'MCP04 · Software Supply Chain Attacks & Dependency Tampering', 'MCPS-SC-005': 'MCP04 · Software Supply Chain Attacks & Dependency Tampering', 'MCPS-SC-006': 'MCP04 · Software Supply Chain Attacks & Dependency Tampering',
  'MCPS-FS-002': 'MCP05 · Command Injection & Execution', 'MCPS-TP-001': 'MCP03 · Tool Poisoning', 'MCPS-TP-002': 'MCP03 · Tool Poisoning', 'MCPS-TP-003': 'MCP06 · Prompt Injection via Contextual Payloads', 'MCPS-TP-004': 'MCP02 · Privilege Escalation via Scope Creep',
}
export const mcpRisk = (ruleId: string, lang: Lang, category: RuleCategory) => MCP_RISK[ruleId] ?? controlMap(lang)[category].mcp
/** Backwards-compatible Spanish exports. */
export const CONTROL_MAP = ES
export const FRAMEWORKS = frameworks('es')
