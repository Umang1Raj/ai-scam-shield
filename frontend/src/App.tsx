import { useCallback, useEffect, useState } from "react";
import { AlertCircle } from "lucide-react";
import {
  analyzeContent,
  fetchAuditLogs,
  fetchCurrentUser,
  fetchHealth,
  fetchHistory,
  loginUser,
  logoutUser,
  registerUser,
} from "./api/client";
import { runGeminiDeepAnalysis, verifyGeminiKey } from "./api/geminiByok";
import { AnalyzerPanel, type AnalysisMode } from "./components/AnalyzerPanel";
import { AuthPanel } from "./components/AuthPanel";
import { EvidencePanel } from "./components/EvidencePanel";
import { HeaderBar } from "./components/HeaderBar";
import { RiskGaugeCard } from "./components/RiskGaugeCard";
import { ScanHistoryTable } from "./components/ScanHistoryTable";
import { SecurityAuditPanel } from "./components/SecurityAuditPanel";
import type {
  AuthUser,
  HealthResponse,
  InputType,
  ScamAnalysisResult,
  ScanHistoryItem,
  SecurityAuditItem,
} from "./types/scam";

export default function App() {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [authChecked, setAuthChecked] = useState(false);
  const [authLoading, setAuthLoading] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [showAuthPanel, setShowAuthPanel] = useState(false);

  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);
  const [checkingHealth, setCheckingHealth] = useState(true);

  const [inputType, setInputType] = useState<InputType>("message");
  const [content, setContent] = useState("");
  const [analysisMode, setAnalysisMode] = useState<AnalysisMode>("standard");

  // BYOK Gemini key: held strictly in React state (memory-only)
  const [byokKey, setByokKey] = useState<string | null>(null);
  const [byokModel, setByokModel] = useState<string | null>(null);
  const [byokCompatibleModels, setByokCompatibleModels] = useState<string[]>([]);
  const [byokDiscoveredCount, setByokDiscoveredCount] = useState<number>(0);
  const [byokVerifying, setByokVerifying] = useState(false);
  const [byokError, setByokError] = useState<string | null>(null);

  const [analyzing, setAnalyzing] = useState(false);
  const [analyzeError, setAnalyzeError] = useState<string | null>(null);
  const [result, setResult] = useState<ScamAnalysisResult | null>(null);

  const HISTORY_LIMIT = 10;
  const [historyItems, setHistoryItems] = useState<ScanHistoryItem[]>([]);
  const [historyTotal, setHistoryTotal] = useState(0);
  const [historyOffset, setHistoryOffset] = useState(0);
  const [historyLoading, setHistoryLoading] = useState(false);
  const [historyError, setHistoryError] = useState<string | null>(null);

  const AUDIT_LIMIT = 10;
  const [auditItems, setAuditItems] = useState<SecurityAuditItem[]>([]);
  const [auditTotal, setAuditTotal] = useState(0);
  const [auditOffset, setAuditOffset] = useState(0);
  const [auditChainValid, setAuditChainValid] = useState<boolean | null>(null);
  const [auditLoading, setAuditLoading] = useState(false);
  const [auditError, setAuditError] = useState<string | null>(null);

  const loadHealth = useCallback(async () => {
    setCheckingHealth(true);
    setHealthError(null);
    try {
      const data = await fetchHealth();
      setHealth(data);
    } catch (err) {
      setHealth(null);
      setHealthError(err instanceof Error ? err.message : "Backend unreachable");
    } finally {
      setCheckingHealth(false);
    }
  }, []);

  const loadHistory = useCallback(async (offset: number) => {
    setHistoryLoading(true);
    setHistoryError(null);
    try {
      const data = await fetchHistory(HISTORY_LIMIT, offset);
      setHistoryItems(data.items);
      setHistoryTotal(data.total);
      setHistoryOffset(data.offset);
    } catch (err) {
      setHistoryError(err instanceof Error ? err.message : "Failed to load history");
    } finally {
      setHistoryLoading(false);
    }
  }, []);

  const loadAudit = useCallback(async (offset: number) => {
    setAuditLoading(true);
    setAuditError(null);
    try {
      const data = await fetchAuditLogs(AUDIT_LIMIT, offset);
      setAuditItems(data.items);
      setAuditTotal(data.total);
      setAuditOffset(data.offset);
      setAuditChainValid(data.chain_valid);
    } catch (err) {
      setAuditError(err instanceof Error ? err.message : "Failed to load audit logs");
    } finally {
      setAuditLoading(false);
    }
  }, []);

  useEffect(() => {
    loadHealth();
    fetchCurrentUser()
      .then((u) => {
        setUser(u);
        if (!u) clearByokState();
      })
      .catch(() => {
        setUser(null);
        clearByokState();
      })
      .finally(() => setAuthChecked(true));
  }, [loadHealth]);

  useEffect(() => {
    if (user) {
      if (user) {
        loadHistory(0);
        loadAudit(0);
      }
    }
  }, [user, loadHistory, loadAudit]);

  const handleAuth = async (email: string, password: string, mode: "login" | "register") => {
    setAuthLoading(true);
    setAuthError(null);
    try {
      const loggedIn =
        mode === "login"
          ? await loginUser(email, password)
          : await registerUser(email, password);
      setUser(loggedIn);
      setShowAuthPanel(false);
    } catch (err) {
      setAuthError(err instanceof Error ? err.message : "Authentication failed");
    } finally {
      setAuthLoading(false);
    }
  };

  const handleLogout = async () => {
    await logoutUser();
    setUser(null);
    clearByokState();
    setByokError(null);
    setAnalysisMode("standard");
    setResult(null);
    setHistoryItems([]);
    setAuditItems([]);
  };

  const clearByokState = () => {
    setByokKey(null);
    setByokModel(null);
    setByokCompatibleModels([]);
    setByokDiscoveredCount(0);
  };

  const handleVerifyByokKey = async (rawKey: string) => {
    setByokVerifying(true);
    setByokError(null);
    try {
      const discovery = await verifyGeminiKey(rawKey);
      setByokKey(rawKey.trim());
      setByokModel(discovery.selectedModel);
      setByokCompatibleModels(discovery.compatibleModels);
      setByokDiscoveredCount(discovery.discoveredCount);
    } catch (err) {
      clearByokState();
      setByokError(err instanceof Error ? err.message : "Key verification failed");
    } finally {
      setByokVerifying(false);
    }
  };

  const handleRemoveByokKey = () => {
    clearByokState();
    setByokError(null);
  };

  const handleAnalyze = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!content.trim()) return;

    setAnalyzing(true);
    setAnalyzeError(null);
    try {
      // Always run deterministic backend analysis first (never sends BYOK key)
      const deterministicRes = await analyzeContent({
        content: content.trim(),
        input_type: inputType,
      });

      if (analysisMode === "deep" && byokKey) {
        try {
          const deepRes = await runGeminiDeepAnalysis(
            byokKey,
            content.trim(),
            inputType,
            deterministicRes,
            byokCompatibleModels.length > 0 ? byokCompatibleModels : byokModel || ""
          );
          setResult(deepRes);
        } catch (deepErr) {
          setResult(deterministicRes);
          setAnalyzeError(
            deepErr instanceof Error
              ? `${deepErr.message} Showing Standard Analysis results.`
              : "Deep AI Analysis failed. Showing Standard Analysis results."
          );
        }
      } else {
        setResult(deterministicRes);
      }

      if (user) {
        loadHistory(0);
        loadAudit(0);
      }
    } catch (err) {
      setAnalyzeError(err instanceof Error ? err.message : "Analysis failed");
    } finally {
      setAnalyzing(false);
    }
  };

  return (
    <div className="app-shell">
      <HeaderBar
        health={health}
        healthError={healthError}
        checkingHealth={checkingHealth}
        onRefreshHealth={loadHealth}
        user={user}
        onLogout={handleLogout}
      />

      <main className="main-content">
        <AnalyzerPanel
          inputType={inputType}
          content={content}
          analysisMode={analysisMode}
          byokVerified={Boolean(byokKey)}
          byokModel={byokModel}
          byokDiscoveredCount={byokDiscoveredCount}
          byokVerifying={byokVerifying}
          byokError={byokError}
          loading={analyzing}
          onInputTypeChange={setInputType}
          onContentChange={setContent}
          onAnalysisModeChange={setAnalysisMode}
          onVerifyByokKey={handleVerifyByokKey}
          onRemoveByokKey={handleRemoveByokKey}
          onSubmit={handleAnalyze}
        />

        {analyzeError && (
          <div className="error-banner" role="alert">
            <AlertCircle size={18} />
            <span>{analyzeError}</span>
          </div>
        )}

        {result && (
          <div className="results-stack">
            <RiskGaugeCard result={result} />
            <EvidencePanel result={result} />
          </div>
        )}

        {!user ? (
          <section className="panel">
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: "1rem", flexWrap: "wrap" }}>
              <p className="empty-note" style={{ margin: 0 }}>
                Sign in or register to save and view your personal Scan History and Security Audit Logs.
              </p>
              <button
                type="button"
                className="secondary-btn"
                onClick={() => setShowAuthPanel((prev) => !prev)}
              >
                {showAuthPanel ? "Hide Sign In" : "Sign In / Register"}
              </button>
            </div>
            {showAuthPanel && (
              <div style={{ marginTop: "1rem" }}>
                <AuthPanel onAuthSuccess={handleAuth} loading={authLoading} error={authError} />
              </div>
            )}
          </section>
        ) : (
          <>
            <ScanHistoryTable
              items={historyItems}
              total={historyTotal}
              limit={HISTORY_LIMIT}
              offset={historyOffset}
              loading={historyLoading}
              error={historyError}
              onPrev={() => loadHistory(Math.max(0, historyOffset - HISTORY_LIMIT))}
              onNext={() => loadHistory(historyOffset + HISTORY_LIMIT)}
            />

            <SecurityAuditPanel
              items={auditItems}
              total={auditTotal}
              limit={AUDIT_LIMIT}
              offset={auditOffset}
              chainValid={auditChainValid}
              loading={auditLoading}
              error={auditError}
              onPrev={() => loadAudit(Math.max(0, auditOffset - AUDIT_LIMIT))}
              onNext={() => loadAudit(auditOffset + AUDIT_LIMIT)}
            />
          </>
        )}
      </main>
    </div>
  );
}
