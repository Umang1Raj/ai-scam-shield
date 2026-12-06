import { ChevronLeft, ChevronRight, History } from "lucide-react";
import type { ScanHistoryItem } from "../types/scam";

interface ScanHistoryTableProps {
  items: ScanHistoryItem[];
  total: number;
  limit: number;
  offset: number;
  loading: boolean;
  error: string | null;
  onPrev: () => void;
  onNext: () => void;
}

export function ScanHistoryTable({
  items,
  total,
  limit,
  offset,
  loading,
  error,
  onPrev,
  onNext,
}: ScanHistoryTableProps) {
  const hasPrev = offset > 0;
  const hasNext = offset + limit < total;

  return (
    <section className="panel">
      <div className="panel-header">
        <h2 className="history-title">
          <History size={18} />
          <span>Recent Scan History</span>
        </h2>
        <span className="history-count">
          {total} {total === 1 ? "scan" : "scans"}
        </span>
      </div>

      {error && <div className="error-banner">{error}</div>}

      {!error && loading && items.length === 0 && (
        <p className="empty-note">Loading scan history...</p>
      )}

      {!error && !loading && items.length === 0 && (
        <p className="empty-note">No scans recorded yet.</p>
      )}

      {items.length > 0 && (
        <>
          <div className="table-wrap">
            <table className="history-table">
              <thead>
                <tr>
                  <th>Date</th>
                  <th>Type</th>
                  <th>Verdict</th>
                  <th>Score</th>
                  <th>Provider</th>
                </tr>
              </thead>
              <tbody>
                {items.map((item) => (
                  <tr key={item.id}>
                    <td>{new Date(item.created_at).toLocaleString()}</td>
                    <td className="mono">{item.input_type.toUpperCase()}</td>
                    <td>
                      <span className={`verdict-badge ${item.verdict}`}>
                        {item.verdict}
                      </span>
                    </td>
                    <td className="mono">{item.risk_score}/100</td>
                    <td className="mono">{item.provider_used}</td>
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
