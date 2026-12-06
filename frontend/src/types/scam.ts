export type InputType = "message" | "email" | "url" | "sms";
export type VerdictType = "safe" | "suspicious" | "scam";
export type SeverityType = "low" | "medium" | "high";
export type ProviderPreference = "gemini" | "meta";

export interface AnalyzeRequest {
  content: string;
  input_type: InputType;
  preferred_provider?: ProviderPreference;
}

export interface HeuristicFinding {
  code: string;
  severity: SeverityType;
  description: string;
}

export interface RedactionSummary {
  redaction_count: number;
  detected_types: string[];
}

export interface ScamAnalysisResult {
  verdict: VerdictType;
  risk_score: number;
  summary: string;
  evidence: string[];
  recommended_actions: string[];
  heuristic_findings: HeuristicFinding[];
  redactions: RedactionSummary;
  provider_used: string;
}

export interface HealthResponse {
  status: string;
  service: string;
  version: string;
  environment: string;
  database: {
    connected: boolean;
    status: string;
  };
}

export interface ScanHistoryItem {
  id: number;
  input_type: string;
  verdict: VerdictType;
  risk_score: number;
  provider_used: string;
  summary: string;
  created_at: string;
}

export interface ScanHistoryResponse {
  items: ScanHistoryItem[];
  total: number;
  limit: number;
  offset: number;
}

export interface SecurityAuditItem {
  id: number;
  event_type: string;
  severity: string;
  action_taken: string;
  details: string;
  created_at: string;
  hash_chained: boolean;
}

export interface SecurityAuditResponse {
  items: SecurityAuditItem[];
  total: number;
  limit: number;
  offset: number;
  chain_valid: boolean;
}

export interface AuthUser {
  id: number;
  email: string;
}
