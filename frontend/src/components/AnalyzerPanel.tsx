import { Link2, Mail, MessageSquare, Search, Smartphone } from "lucide-react";
import type { InputType, ProviderPreference } from "../types/scam";

interface AnalyzerPanelProps {
  inputType: InputType;
  content: string;
  preferredProvider: ProviderPreference | "auto";
  loading: boolean;
  onInputTypeChange: (type: InputType) => void;
  onContentChange: (value: string) => void;
  onProviderChange: (provider: ProviderPreference | "auto") => void;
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
  preferredProvider,
  loading,
  onInputTypeChange,
  onContentChange,
  onProviderChange,
  onSubmit,
}: AnalyzerPanelProps) {
  const activeMode = INPUT_MODES.find((m) => m.id === inputType) ?? INPUT_MODES[0];

  return (
    <section className="panel">
      <div className="panel-header">
        <h2>Analyze Suspicious Content</h2>
        <div className="provider-select">
          <label htmlFor="provider-select">AI Provider</label>
          <select
            id="provider-select"
            value={preferredProvider}
            onChange={(e) => onProviderChange(e.target.value as ProviderPreference | "auto")}
            disabled={loading}
          >
            <option value="auto">Auto (Gemini → Meta)</option>
            <option value="gemini">Gemini</option>
            <option value="meta">Meta Llama</option>
          </select>
        </div>
      </div>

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
          <button type="submit" className="primary-btn" disabled={loading || !content.trim()}>
            <Search size={16} />
            <span>{loading ? "Analyzing..." : "Analyze Threat"}</span>
          </button>
        </div>
      </form>
    </section>
  );
}
