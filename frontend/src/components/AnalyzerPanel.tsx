import { useState } from "react";
import {
  ExternalLink,
  Eye,
  EyeOff,
  KeyRound,
  Link2,
  Mail,
  MessageSquare,
  Search,
  Smartphone,
  Sparkles,
  Trash2,
} from "lucide-react";
import type { InputType } from "../types/scam";

export type AnalysisMode = "standard" | "deep";

interface AnalyzerPanelProps {
  inputType: InputType;
  content: string;
  analysisMode: AnalysisMode;
  byokVerified: boolean;
  byokModel?: string | null;
  byokDiscoveredCount?: number;
  byokVerifying: boolean;
  byokError: string | null;
  loading: boolean;
  onInputTypeChange: (type: InputType) => void;
  onContentChange: (value: string) => void;
  onAnalysisModeChange: (mode: AnalysisMode) => void;
  onVerifyByokKey: (key: string) => Promise<void>;
  onRemoveByokKey: () => void;
  onSubmit: (e: React.FormEvent) => void;
}

const INPUT_MODES: { id: InputType; label: string; icon: typeof MessageSquare; placeholder: string }[] = [
  {
    id: "message",
    label: "Message",
    icon: MessageSquare,
    placeholder: "Paste a suspicious chat message, DM, or social engineering text...",
  },
  {
    id: "email",
    label: "Email",
    icon: Mail,
    placeholder: "Paste suspicious email content or headers...",
  },
  {
    id: "url",
    label: "URL",
    icon: Link2,
    placeholder: "Paste a suspicious URL (e.g. https://example.com/verify) — never fetched...",
  },
  {
    id: "sms",
    label: "SMS",
    icon: Smartphone,
    placeholder: "Paste a suspicious SMS or OTP alert...",
  },
];

export function AnalyzerPanel({
  inputType,
  content,
  analysisMode,
  byokVerified,
  byokModel = null,
  byokDiscoveredCount = 0,
  byokVerifying,
  byokError,
  loading,
  onInputTypeChange,
  onContentChange,
  onAnalysisModeChange,
  onVerifyByokKey,
  onRemoveByokKey,
  onSubmit,
}: AnalyzerPanelProps) {
  const [keyInput, setKeyInput] = useState("");
  const [showKey, setShowKey] = useState(false);

  const activeMode = INPUT_MODES.find((m) => m.id === inputType) ?? INPUT_MODES[0];

  const handleVerifyClick = async () => {
    await onVerifyByokKey(keyInput);
  };

  const handleRemoveClick = () => {
    setKeyInput("");
    onRemoveByokKey();
  };

  return (
    <section className="panel">
      <div className="panel-header">
        <h2>Analyze Suspicious Content</h2>
        <div className="mode-toggle" role="group" aria-label="Analysis Mode">
          <button
            type="button"
            className={`mode-tab ${analysisMode === "standard" ? "active" : ""}`}
            onClick={() => onAnalysisModeChange("standard")}
            disabled={loading}
          >
            <span>Standard Analysis</span>
          </button>
          <button
            type="button"
            className={`mode-tab ${analysisMode === "deep" ? "active" : ""}`}
            onClick={() => onAnalysisModeChange("deep")}
            disabled={loading}
          >
            <Sparkles size={14} />
            <span>Deep AI Analysis</span>
          </button>
        </div>
      </div>

      {analysisMode === "deep" && (
        <div className="byok-panel">
          <div className="byok-header">
            <span className="byok-title">
              <KeyRound size={15} />
              <span>Gemini BYOK Setup</span>
            </span>
            <span className={`verdict-badge ${byokVerified ? "safe" : "suspicious"}`}>
              {byokVerified ? "Key Verified (In-Memory)" : "Key Required"}
            </span>
          </div>

          <p className="byok-note">
            Your Gemini API key stays in browser memory only (never stored or sent to our backend).
            Deep Analysis sends scan content directly from your browser to Google.{" "}
            <a
              href="https://aistudio.google.com/app/apikey"
              target="_blank"
              rel="noopener noreferrer"
              className="byok-link"
            >
              Get Gemini API Key <ExternalLink size={12} />
            </a>
          </p>

          <div className="byok-controls">
            <div className="byok-input-wrap">
              <input
                type={showKey ? "text" : "password"}
                value={keyInput}
                onChange={(e) => setKeyInput(e.target.value)}
                placeholder="Paste your Google Gemini API key (AIza...)"
                disabled={byokVerifying || loading}
                aria-label="Gemini API Key"
              />
              <button
                type="button"
                className="icon-btn"
                onClick={() => setShowKey((s) => !s)}
                aria-label={showKey ? "Hide API key" : "Show API key"}
              >
                {showKey ? <EyeOff size={14} /> : <Eye size={14} />}
              </button>
            </div>

            <button
              type="button"
              className="primary-btn"
              onClick={handleVerifyClick}
              disabled={byokVerifying || !keyInput.trim()}
            >
              {byokVerifying ? "Discovering & testing..." : "Verify & Enable"}
            </button>

            {byokVerified && (
              <button
                type="button"
                className="page-btn"
                onClick={handleRemoveClick}
                disabled={byokVerifying || loading}
              >
                <Trash2 size={14} />
                <span>Remove API Key</span>
              </button>
            )}
          </div>

          {byokVerified && byokModel && (
            <p className="byok-note" style={{ marginTop: "0.5rem" }}>
              Selected model: <strong>{byokModel}</strong> ({byokDiscoveredCount} compatible{" "}
              {byokDiscoveredCount === 1 ? "model" : "models"} discovered)
            </p>
          )}

          {byokError && (
            <div className="error-banner" role="alert" style={{ marginTop: "0.65rem" }}>
              <span>{byokError}</span>
              {keyInput.trim() && (
                <button
                  type="button"
                  className="secondary-btn"
                  style={{ marginLeft: "0.5rem" }}
                  onClick={() => onVerifyByokKey(keyInput)}
                  disabled={byokVerifying || loading}
                >
                  Retry Discovery
                </button>
              )}
            </div>
          )}
        </div>
      )}

      <div className="mode-tabs" role="tablist">
        {INPUT_MODES.map((mode) => {
          const Icon = mode.icon;
          const active = mode.id === inputType;
          return (
            <button
              key={mode.id}
              type="button"
              role="tab"
              aria-selected={active}
              className={`mode-tab ${active ? "active" : ""}`}
              onClick={() => onInputTypeChange(mode.id)}
              disabled={loading}
            >
              <Icon size={15} />
              <span>{mode.label}</span>
            </button>
          );
        })}
      </div>

      <form onSubmit={onSubmit} className="analyzer-form">
        <textarea
          rows={6}
          value={content}
          onChange={(e) => onContentChange(e.target.value)}
          placeholder={activeMode.placeholder}
          disabled={loading}
          required
        />

        <div className="form-footer">
          <span className="privacy-note">
            Credentials are automatically redacted before AI analysis. URLs are never fetched.
          </span>
          <button
            type="submit"
            className="primary-btn"
            disabled={loading || !content.trim() || (analysisMode === "deep" && !byokVerified)}
          >
            <Search size={16} />
            <span>{loading ? "Analyzing..." : "Analyze Threat"}</span>
          </button>
        </div>
      </form>
    </section>
  );
}
