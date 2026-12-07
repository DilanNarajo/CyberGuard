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

export interface SecurityEvent {
  id: number;
  timestamp: string;
  source_ip: string;
  target_host: string;
  event_type: string;
  severity: string;
  username: string | null;
  service: string;
  result: string;
  details: string;
  log_source: string;
  status: string;
  untrusted_payload_warning?: boolean;
}

export interface Alert {
  id: number;
  code: string;
  rule_id: string;
  rule_name: string;
  severity: string;
  source_ip: string;
  summary: string;
  event_ids: number[];
  event_count: number;
  window_start: string;
  window_end: string;
  status: string;
  incident_id: number | null;
  created_at: string;
  sampleEvents?: SecurityEvent[];
}

export interface RulesRunResult {
  executedAt: string;
  range: { desde: string | null; hasta: string | null };
  rulesEvaluated: number;
  eventsAnalyzed: number;
  newAlertsCount: number;
  existingAlertsCount: number;
  newAlerts: Alert[];
  alerts: Alert[];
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
  alert_ids?: string[];
}

export interface SocSummary {
  generatedAt: string;
  posture: string;
  kpis: {
    totalEvents: number;
    criticalAlerts: number;
    activeAlerts: number;
    totalIncidents: number;
    openIncidents: number;
    suspiciousIps: number;
    logFilesCount: number;
    playbooksCount: number;
    reportsCount: number;
  };
  eventsBySeverity: { severity: string; count: number }[];
  alertsBySeverity: { severity: string; count: number }[];
  eventsByType: { event_type: string; count: number }[];
  incidentsByStatus: { status: string; count: number }[];
  failedByHour: { hour_key: string; hour: string; fallidos: number; exitosos: number }[];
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

export interface ImportLogsResult {
  file: string;
  detectedType: string;
  totalLines: number;
  normalizedCount: number;
  insertedCount: number;
  duplicatesSkipped: number;
  invalidLinesSkipped: number;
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
  localActivity: { eventsCount: number; alertsCount?: number; incidentsCount: number; events: SecurityEvent[]; alerts?: Alert[]; incidents: Incident[] };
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
  transport?: string;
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
  mcpTransport?: string;
  mcpEndpoint?: string;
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
