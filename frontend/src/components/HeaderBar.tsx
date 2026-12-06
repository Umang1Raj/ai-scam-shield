import { Database, LogOut, RefreshCw, ShieldCheck } from "lucide-react";
import type { AuthUser, HealthResponse } from "../types/scam";

interface HeaderBarProps {
  health: HealthResponse | null;
  healthError: string | null;
  checkingHealth: boolean;
  onRefreshHealth: () => void;
  user?: AuthUser | null;
  onLogout?: () => void;
}

export function HeaderBar({
  health,
  healthError,
  checkingHealth,
  onRefreshHealth,
  user,
  onLogout,
}: HeaderBarProps) {
  const apiOk = health?.status === "ok";
  const dbOk = health?.database.connected ?? false;

  return (
    <header className="topbar">
      <div className="brand">
        <div className="brand-icon">
          <ShieldCheck size={24} />
        </div>
        <div>
          <h1>AI Scam Shield</h1>
          <p className="brand-sub">Threat &amp; Phishing Intelligence</p>
        </div>
      </div>

      <div className="status-group">
        <div className={`status-pill ${apiOk ? "ok" : "err"}`}>
          <span className="dot" />
          <span>API: {healthError ? "Offline" : apiOk ? "Connected" : "Checking"}</span>
        </div>

        <div className={`status-pill ${dbOk ? "ok" : "warn"}`}>
          <Database size={14} />
          <span>DB: {health ? (dbOk ? "Connected" : health.database.status) : "Unknown"}</span>
        </div>

        <button
          type="button"
          className="icon-btn"
          onClick={onRefreshHealth}
          disabled={checkingHealth}
          title="Refresh system status"
        >
          <RefreshCw size={15} className={checkingHealth ? "spin" : ""} />
        </button>

        {user && onLogout && (
          <button
            type="button"
            className="page-btn"
            onClick={onLogout}
            title={`Signed in as ${user.email}`}
          >
            <LogOut size={14} />
            <span>Logout</span>
          </button>
        )}
      </div>
    </header>
  );
}
