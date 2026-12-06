import { AlertTriangle, Cpu, Lock, ShieldAlert, ShieldCheck } from "lucide-react";
import type { ScamAnalysisResult } from "../types/scam";

interface RiskGaugeCardProps {
  result: ScamAnalysisResult;
}

export function RiskGaugeCard({ result }: RiskGaugeCardProps) {
  const verdictConfig = {
    safe: { label: "Low Risk", cls: "safe", icon: ShieldCheck },
    suspicious: { label: "Suspicious", cls: "suspicious", icon: AlertTriangle },
    scam: { label: "High Risk / Scam", cls: "scam", icon: ShieldAlert },
  }[result.verdict];

  const VerdictIcon = verdictConfig.icon;

  return (
    <section className="panel risk-card">
      <div className="panel-header">
        <h2>Risk Assessment</h2>
        <span className={`verdict-badge ${verdictConfig.cls}`}>
          <VerdictIcon size={15} />
          <span>{verdictConfig.label}</span>
        </span>
      </div>

      <div className="score-row">
        <div className="score-value">
          <span className={`score-num ${verdictConfig.cls}`}>{result.risk_score}</span>
          <span className="score-max">/ 100</span>
        </div>
        <div className="meter-track">
          <div
            className={`meter-fill ${verdictConfig.cls}`}
            style={{ width: `${Math.min(100, Math.max(0, result.risk_score))}%` }}
          />
        </div>
      </div>

      <div className="meta-row">
        <div className="meta-chip">
          <Cpu size={14} />
          <span>Provider: {result.provider_used}</span>
        </div>
        {result.redactions.redaction_count > 0 && (
          <div className="meta-chip redacted">
            <Lock size={14} />
            <span>
              {result.redactions.redaction_count} credential(s) redacted (
              {result.redactions.detected_types.join(", ")})
            </span>
          </div>
        )}
      </div>
    </section>
  );
}
