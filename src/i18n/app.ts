import type { Lang } from './lang'
import type { Severity } from '../types/mcp.types'
import type { RemovalReason } from '../engine/remediator'

/** Strings of the navigation, profile, correction plan and tooltips (v1.8.0). */
const ES = {
  secAnalyse: 'Analizar', secPlan: 'Corregir', secLearn: 'Aprender', tabPlan: 'Plan', more: 'Más', moreTitle: 'Más secciones', moreKicker: 'Navegación', preferences: 'Preferencias',
  subs: { auditor: 'Tu configuración MCP', integridad: 'Cambios en las herramientas', harness: 'Skills, reglas y hooks', plan: 'Tareas con fecha', simulador: 'Ataque paso a paso', gobernanza: 'OWASP, NSA, ISO', ayuda: 'Guía, reglas y acerca de' } as Record<string, string>,
  profile: 'Perfil', profileAdd: 'Añade tu nombre', profileTitle: 'Tu perfil', profileBody: 'Aparece en el informe impreso, el Markdown y el plan. Se guarda solo en este navegador y «Reiniciar» lo borra.', pName: 'Nombre', pRole: 'Puesto', pOrg: 'Organización', save: 'Guardar', clear: 'Borrar perfil', saved: 'Perfil guardado', by: 'Auditado por',
  dzTitle: 'Suelta aquí tu configuración', dzHint: 'o pulsa para elegir el fichero', dzActive: 'Suelta para analizar', dzDone: 'Fichero leído', dzFormats: 'Clientes compatibles',
  detected: 'Formato', edTitle: 'Tu configuración', findings: 'Hallazgos', showAll: (n: number) => `Ver los ${n} hallazgos`, showLess: 'Ver menos', makePlan: 'Crear plan de corrección',
  planKicker: 'Del hallazgo al arreglo', planTitle: 'Plan de corrección', planSub: 'Cada hallazgo es una tarea con fecha límite según su gravedad. Cambia las fechas, marca lo que corrijas y llévate el plan a tu calendario.',
  planEmpty: 'Todavía no hay nada que corregir', planEmptyBody: 'Analiza una configuración en el Auditor o ficheros en Harness-Shield y sus hallazgos aparecerán aquí como tareas.', planGo: 'Ir al Auditor', planDemo: 'Probar con un ejemplo', planClean: 'Sin hallazgos: no hay tareas pendientes.', planBroken: 'La configuración no se puede leer', planBrokenBody: 'Corrige el error que indica el Auditor. Mientras tanto no se puede saber si hay algo que arreglar.',
  fAll: 'Todas', fOpen: 'Pendientes', fLate: 'Vencidas', due: 'Fecha límite', dueFor: (x: string) => `Fecha límite de ${x}`, late: 'Vencida', today: 'Hoy', doneN: (d: number, n: number) => `${d} de ${n} corregidas`, markDone: (x: string) => `Marcar como corregida: ${x}`,
  exportIcs: 'Calendario (.ics)', exportPlan: 'Markdown', prevMonth: 'Mes anterior', nextMonth: 'Mes siguiente', dayTasks: (d: string, n: number) => `${d}: ${n === 0 ? 'sin tareas' : n === 1 ? '1 tarea' : `${n} tareas`}`, onlyDay: (d: string) => `Tareas del ${d}`, clearDay: 'Ver todas', noneHere: 'Ninguna tarea con este filtro.',
  sla: 'Plazos', slaText: (d: Record<Severity, number>) => `Crítica ${d.critical} día, alta ${d.high}, media ${d.medium}, baja ${d.low}. Son una propuesta: cámbialas según tu política.`, planNote: 'Marcar una tarea no comprueba nada: vuelve a pegar la configuración corregida en el Auditor y, si está bien, el hallazgo desaparece. Aquí solo se guardan una huella y la fecha de cada tarea, nunca el contenido.',
  removedWhy: { poisoned: 'instrucciones ocultas en sus herramientas', malware: 'paquete malicioso conocido', download: 'descarga o esconde el código que ejecuta' } as Record<RemovalReason, string>, removed: 'Servidores eliminados de la configuración corregida',
  nApinet: 'Parecen necesitar internet y el contenedor generado no tiene red, así que no funcionarán tal cual. Crea una red de Docker con lista de salida permitida y cambia --network none por ella', nLocal: 'Son programas instalados en tu equipo: se han limpiado sus opciones, pero siguen corriendo sin aislar', nBridge: 'Conservan mcp-remote, en una versión sin vulnerabilidades conocidas, porque Claude Desktop lo necesita. Si tu cliente admite servidores remotos, usa la URL directamente',
  hardNative: (f: string) => `En el mismo formato que tu fichero: ${f}.`,
  tips: {
    more: 'Más información', score: 'De 0 a 100: cada hallazgo suma según su gravedad (crítica 25, alta 12, media 6, baja 2). Una A solo se da si todas las reglas pudieron ejecutarse.',
    hardened: 'La configuración se reconstruye desde una base segura y se vuelve a analizar con las mismas reglas. Solo se llama endurecida si no queda nada crítico ni alto.',
    coverage: 'Qué reglas se han ejecutado y con qué resultado. Las de Tool Poisoning necesitan el inventario de herramientas del servidor.', tools: 'Pide tools/list al servidor (por ejemplo, con MCP Inspector) y pega aquí la respuesta. Es donde se esconden las instrucciones envenenadas.',
    plan: 'La fecha se fija el primer día que ves el hallazgo y no se mueve sola.', compose: 'Un único docker-compose con la imagen de cada servidor que se descarga de npm o PyPI. Construye las imágenes antes de usar la configuración endurecida.',
  },
  aboutAuthor: 'Autor', aboutRole: 'Ciberseguridad: pentesting, blue team y GRC', aboutLinks: 'Enlaces del autor', portfolio: 'Portfolio', catalog: (d: string, n: number) => `Catálogo de vulnerabilidades: ${n} paquetes MCP, con fecha ${d}. La página no se conecta a internet, así que no conoce lo publicado después.`,
  grpRules: 'Reglas',
}
const EN: typeof ES = {
  secAnalyse: 'Analyse', secPlan: 'Fix', secLearn: 'Learn', tabPlan: 'Plan', more: 'More', moreTitle: 'More sections', moreKicker: 'Navigation', preferences: 'Preferences',
  subs: { auditor: 'Your MCP configuration', integridad: 'Changes in the tools', harness: 'Skills, rules and hooks', plan: 'Tasks with a date', simulador: 'Attack step by step', gobernanza: 'OWASP, NSA, ISO', ayuda: 'Guide, rules and about' },
  profile: 'Profile', profileAdd: 'Add your name', profileTitle: 'Your profile', profileBody: 'Shown on the printed report, the Markdown and the plan. Stored only in this browser; “Reset” deletes it.', pName: 'Name', pRole: 'Role', pOrg: 'Organisation', save: 'Save', clear: 'Delete profile', saved: 'Profile saved', by: 'Audited by',
  dzTitle: 'Drop your configuration here', dzHint: 'or press to choose the file', dzActive: 'Drop to analyse', dzDone: 'File read', dzFormats: 'Supported clients',
  detected: 'Format', edTitle: 'Your configuration', findings: 'Findings', showAll: n => `Show all ${n} findings`, showLess: 'Show fewer', makePlan: 'Create correction plan',
  planKicker: 'From finding to fix', planTitle: 'Correction plan', planSub: 'Every finding is a task with a deadline set by its severity. Change the dates, tick what you fix and take the plan to your calendar.',
  planEmpty: 'Nothing to fix yet', planEmptyBody: 'Analyse a configuration in the Auditor or files in Harness-Shield and their findings will appear here as tasks.', planGo: 'Go to the Auditor', planDemo: 'Try an example', planClean: 'No findings: no pending tasks.', planBroken: 'The configuration cannot be read', planBrokenBody: 'Fix the error shown in the Auditor. Until then there is no way to know whether anything needs fixing.',
  fAll: 'All', fOpen: 'Pending', fLate: 'Overdue', due: 'Deadline', dueFor: x => `Deadline for ${x}`, late: 'Overdue', today: 'Today', doneN: (d, n) => `${d} of ${n} fixed`, markDone: x => `Mark as fixed: ${x}`,
  exportIcs: 'Calendar (.ics)', exportPlan: 'Markdown', prevMonth: 'Previous month', nextMonth: 'Next month', dayTasks: (d, n) => `${d}: ${n === 0 ? 'no tasks' : n === 1 ? '1 task' : `${n} tasks`}`, onlyDay: d => `Tasks for ${d}`, clearDay: 'Show all', noneHere: 'No tasks match this filter.',
  sla: 'Deadlines', slaText: d => `Critical ${d.critical} day, high ${d.high}, medium ${d.medium}, low ${d.low}. They are a proposal: change them to match your policy.`, planNote: 'Ticking a task checks nothing: paste the fixed configuration into the Auditor again and, if it is right, the finding goes away. Only a fingerprint and the date of each task are stored here, never the content.',
  removedWhy: { poisoned: 'hidden instructions in its tools', malware: 'known malicious package', download: 'downloads or hides the code it runs' }, removed: 'Servers removed from the fixed configuration',
  nApinet: 'They seem to need the internet and the generated container has no network, so they will not work as is. Create a Docker network with an egress allow-list and use it instead of --network none', nLocal: 'They are programs installed on your machine: their options were cleaned, but they still run without isolation', nBridge: 'They keep mcp-remote, in a version with no known vulnerabilities, because Claude Desktop needs it. If your client supports remote servers, use the URL directly',
  hardNative: f => `In the same format as your file: ${f}.`,
  tips: {
    more: 'More information', score: 'From 0 to 100: each finding adds up by severity (critical 25, high 12, medium 6, low 2). An A is only given when every rule could run.',
    hardened: 'The configuration is rebuilt from a safe baseline and scanned again with the same rules. It is only called hardened when nothing critical or high remains.',
    coverage: 'Which rules ran and what they concluded. The Tool Poisoning rules need the tool inventory of the server.', tools: 'Ask the server for tools/list (for example with MCP Inspector) and paste the answer here. That is where poisoned instructions hide.',
    plan: 'The date is set the first day you see the finding and does not move by itself.', compose: 'A single docker-compose with the image of every server downloaded from npm or PyPI. Build the images before using the hardened configuration.',
  },
  aboutAuthor: 'Author', aboutRole: 'Cybersecurity: pentesting, blue team and GRC', aboutLinks: 'Author links', portfolio: 'Portfolio', catalog: (d, n) => `Vulnerability catalogue: ${n} MCP packages, dated ${d}. The page never connects to the internet, so it does not know what was published later.`,
  grpRules: 'Rules',
}
export const APP = { es: ES, en: EN }
export const appStrings = (lang: Lang) => APP[lang]
