import { ChevronLeft, ChevronRight, ShieldAlert, ShieldCheck } from "lucide-react";
import type { SecurityAuditItem } from "../types/scam";

interface SecurityAuditPanelProps {
  items: SecurityAuditItem[];
  total: number;
  limit: number;
  offset: number;
  chainValid: boolean | null;
  loading: boolean;
  error: string | null;
  onPrev: () => void;
  onNext: () => void;
}

export function SecurityAuditPanel({
  items,
  total,
  limit,
  offset,
  chainValid,
  loading,
  error,
  onPrev,
  onNext,
}: SecurityAuditPanelProps) {
  const hasPrev = offset > 0;
  const hasNext = offset + limit < total;

  return (
    <section className="panel">
      <div className="panel-header">
        <h2 className="history-title">
          <ShieldCheck size={18} />
          <span>Security Audit Log</span>
        </h2>

        {chainValid !== null && (
          <span className={`verdict-badge ${chainValid ? "safe" : "scam"}`}>
            {chainValid ? <ShieldCheck size={14} /> : <ShieldAlert size={14} />}
            <span>{chainValid ? "Hash Chain: Verified" : "Hash Chain: Verification failed"}</span>
          </span>
        )}
      </div>

      {error && <div className="error-banner">{error}</div>}

      {!error && loading && items.length === 0 && (
        <p className="empty-note">Loading security audit logs...</p>
      )}

      {!error && !loading && items.length === 0 && (
        <p className="empty-note">No security audit events recorded yet.</p>
      )}

      {items.length > 0 && (
        <>
          <div className="table-wrap">
            <table className="history-table">
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>Event</th>
                  <th>Severity</th>
                  <th>Action</th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                {items.map((item) => (
                  <tr key={item.id}>
                    <td>{new Date(item.created_at).toLocaleString()}</td>
                    <td className="mono">{item.event_type}</td>
                    <td>
                      <span className={`heuristic-tag sev-${item.severity}`}>
                        {item.severity}
                      </span>
                    </td>
                    <td className="mono">{item.action_taken}</td>
                    <td>{item.details}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="pagination-row">
            <button
              type="button"
              className="page-btn"
              onClick={onPrev}
              disabled={!hasPrev || loading}
            >
              <ChevronLeft size={15} />
              <span>Previous</span>
            </button>
            <span className="page-info">
              Showing {offset + 1}–{Math.min(offset + items.length, total)} of {total}
            </span>
            <button
              type="button"
              className="page-btn"
              onClick={onNext}
              disabled={!hasNext || loading}
            >
              <span>Next</span>
              <ChevronRight size={15} />
            </button>
          </div>
        </>
      )}
    </section>
  );
}
