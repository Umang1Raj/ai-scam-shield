/// <reference types="vite/client" />
import type {
  AnalyzeRequest,
  AuthUser,
  HealthResponse,
  ScamAnalysisResult,
  ScanHistoryResponse,
  SecurityAuditResponse,
} from "../types/scam";

const API_BASE = import.meta.env.VITE_API_BASE_URL || "/api/v1";

async function parseError(res: Response, fallback: string): Promise<string> {
  try {
    const body = await res.json();
    if (body?.detail) return String(body.detail);
  } catch {
    // ignore non-JSON body
  }
  return `${fallback} (HTTP ${res.status})`;
}

export async function fetchHealth(): Promise<HealthResponse> {
  const res = await fetch(`${API_BASE}/health`, { credentials: "include" });
  if (!res.ok) throw new Error(await parseError(res, "Health check failed"));
  return res.json();
}

export async function fetchCurrentUser(): Promise<AuthUser | null> {
  const res = await fetch(`${API_BASE}/auth/me`, { credentials: "include" });
  if (res.status === 401) return null;
  if (!res.ok) throw new Error(await parseError(res, "Session check failed"));
  return res.json();
}

export async function registerUser(email: string, password: string): Promise<AuthUser> {
  const res = await fetch(`${API_BASE}/auth/register`, {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, password }),
  });
  if (!res.ok) throw new Error(await parseError(res, "Registration failed"));
  return res.json();
}

export async function loginUser(email: string, password: string): Promise<AuthUser> {
  const res = await fetch(`${API_BASE}/auth/login`, {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, password }),
  });
  if (!res.ok) throw new Error(await parseError(res, "Login failed"));
  return res.json();
}

export async function logoutUser(): Promise<void> {
  await fetch(`${API_BASE}/auth/logout`, {
    method: "POST",
    credentials: "include",
  });
}

export async function analyzeContent(
  payload: AnalyzeRequest
): Promise<ScamAnalysisResult> {
  const res = await fetch(`${API_BASE}/analyze`, {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!res.ok) throw new Error(await parseError(res, "Analysis failed"));
  return res.json();
}

export async function fetchHistory(
  limit = 10,
  offset = 0
): Promise<ScanHistoryResponse> {
  const res = await fetch(`${API_BASE}/history?limit=${limit}&offset=${offset}`, {
    credentials: "include",
  });
  if (!res.ok) throw new Error(await parseError(res, "Failed to load scan history"));
  return res.json();
}

export async function fetchAuditLogs(
  limit = 10,
  offset = 0
): Promise<SecurityAuditResponse> {
  const res = await fetch(`${API_BASE}/audit?limit=${limit}&offset=${offset}`, {
    credentials: "include",
  });
  if (!res.ok) throw new Error(await parseError(res, "Failed to load security audit logs"));
  return res.json();
}
