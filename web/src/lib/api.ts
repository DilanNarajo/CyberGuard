/** Cliente de la API REST del backend Express. Todas las rutas terminan en llamadas MCP. */

export async function api<T = any>(url: string, options: RequestInit = {}): Promise<T> {
  const res = await fetch(url, {
    ...options,
    headers: { "Content-Type": "application/json", ...(options.headers || {}) }
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Error HTTP ${res.status}`);
  return data as T;
}

/* ── Tipos de los datos que devuelven las tools/resources MCP ── */

export interface SecurityEvent {
  id: number;
  timestamp: string;
  source_ip: string;
  target_host: string;
  event_type: string;
  severity: string;
  username: string | null;
  details: string;
  log_source: string;
  status: string;
}

export interface Incident {
  id: number;
  code: string;
  created_at: string;
  updated_at: string;
  title: string;
  category: string;
  severity: string;
  source_ip: string | null;
  status: string;
  mitre_tactic: string | null;
  description: string;
  recommendation: string;
  analyst_notes: string | null;
}

export interface SocSummary {
  generatedAt: string;
  posture: string;
  kpis: {
    totalEvents: number;
    criticalAlerts: number;
    totalIncidents: number;
    openIncidents: number;
    suspiciousIps: number;
    logFilesCount: number;
    playbooksCount: number;
    reportsCount: number;
  };
  eventsBySeverity: { severity: string; count: number }[];
  eventsByType: { event_type: string; count: number }[];
  incidentsByStatus: { status: string; count: number }[];
  topSourceIps: { source_ip: string; events: number; high_risk_events: number }[];
  availableResources: { logs: string[]; playbooks: string[]; reports: string[] };
}

export interface Finding {
  type: string;
  severity: string;
  sourceIp: string;
  count: number;
  mitre: string;
  summary: string;
  recommendation: string;
  sampleLines: string[];
  logFile?: string;
}

export interface LogAnalysis {
  source: string;
  analyzedAt: string;
  totalLines: number;
  findingsCount: number;
  severityCounts: Record<string, number>;
  topIps: { ip: string; hits: number }[];
  findings: Finding[];
}

export interface PatternResult {
  executedAt: string;
  umbralIntentos: number;
  dbPatterns: {
    repeatedOffenderIps: { source_ip: string; total_events: number; event_types: string; max_severity: string; last_seen: string }[];
    criticalUnhandledEvents: SecurityEvent[];
  };
  logCorrelation: { filesScanned: string[]; totalFindings: number; findings: Finding[] };
  defensiveRecommendations: string[];
}

export interface IpIntel {
  ip: string;
  checkedAt: string;
  networkScope: { scope: string; routable: boolean; label: string };
  riskAssessment: { score: number; level: string };
  localIntelligence: { classification: string; risk_score: number; country: string; isp: string; notes: string; last_seen: string } | null;
  externalOsint:
    | { provider: string; country?: string; region?: string; city?: string; isp?: string; org?: string; asn?: string; isProxyOrVpn?: boolean; isHostingProvider?: boolean; unavailable?: boolean; note?: string }
    | null;
  localActivity: { eventsCount: number; incidentsCount: number; events: SecurityEvent[]; incidents: Incident[] };
  defensiveRecommendation: string;
}

export interface ResourceContent {
  uri: string;
  mimeType: string;
  text: string;
}

export interface McpTool {
  name: string;
  description?: string;
  inputSchema?: { properties?: Record<string, { type?: string; description?: string; enum?: string[] }>; required?: string[] };
}

export interface Capabilities {
  tools: McpTool[];
  resources: { uri: string; name: string; description?: string; mimeType?: string }[];
  resourceTemplates: { uriTemplate: string; name: string; description?: string }[];
  prompts: { name: string; description?: string; arguments?: { name: string }[] }[];
}

export interface Trace {
  id: number;
  timestamp: string;
  caller: string;
  operation: string;
  target: string;
  args: Record<string, unknown>;
  durationMs: number;
  status: string;
  preview: string;
  error: string | null;
}

export interface AiProvider {
  id: string;
  label: string;
  model: string;
  configured: boolean;
  needsKey: boolean;
  keyEnv: string | null;
}

export interface AiStatus {
  configuredProvider: string;
  activeProvider: string;
  activeLabel: string;
  activeModel: string;
  providers: AiProvider[];
}

export interface Health {
  status: string;
  mcpConnected: boolean;
  toolsCount: number;
  resourcesCount: number;
  resourceTemplatesCount: number;
  ai: AiStatus;
}

export interface ToolCall {
  tool: string;
  args: Record<string, unknown>;
  status: string;
  durationMs: number;
  summary: string;
}

export interface ChatResult {
  reply: string;
  provider: string;
  providerLabel?: string;
  model: string;
  toolCallsExecuted: ToolCall[];
  warning?: string;
}
