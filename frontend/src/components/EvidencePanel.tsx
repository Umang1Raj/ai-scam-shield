import { CheckCircle2, FileWarning, ListChecks } from "lucide-react";
import type { ScamAnalysisResult } from "../types/scam";

interface EvidencePanelProps {
  result: ScamAnalysisResult;
}

export function EvidencePanel({ result }: EvidencePanelProps) {
  return (
    <section className="panel evidence-panel">
      <h2>Analysis &amp; Evidence</h2>
      <p className="summary-text">{result.summary}</p>

      <div className="evidence-grid">
        <div className="sub-card">
          <h3>
            <FileWarning size={16} />
            <span>Detected Indicators</span>
          </h3>
          {result.evidence.length === 0 ? (
            <p className="empty-note">No threat indicators detected.</p>
          ) : (
            <ul className="bullet-list">
              {result.evidence.map((item, idx) => (
                <li key={idx}>{item}</li>
              ))}
            </ul>
          )}
        </div>

        <div className="sub-card">
          <h3>
            <ListChecks size={16} />
            <span>Recommended Actions</span>
          </h3>
          {result.recommended_actions.length === 0 ? (
            <p className="empty-note">No specific actions required.</p>
          ) : (
            <ul className="action-list">
              {result.recommended_actions.map((action, idx) => (
                <li key={idx}>
                  <CheckCircle2 size={14} />
                  <span>{action}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>

      {result.heuristic_findings.length > 0 && (
        <div className="heuristics-box">
          <h3>Deterministic Security Checks</h3>
          <div className="heuristic-tags">
            {result.heuristic_findings.map((f, idx) => (
              <span key={idx} className={`heuristic-tag sev-${f.severity}`} title={f.description}>
                {f.code} ({f.severity})
              </span>
            ))}
          </div>
        </div>
      )}
    </section>
  );
}
