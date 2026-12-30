import { useEffect, useState } from "react";
import { fetchScanHistory } from "../api";
import type { ScanHistoryItem, ScanHistoryResponse, Verdict } from "../types";

interface Props {
  apiBaseUrl: string;
  refreshToken: number;
  onReportFalsePositive: (scan: ScanHistoryItem) => void;
  onQuickListRule: (listType: "allow" | "block", scan: ScanHistoryItem) => void;
}

export function ScanHistorySection({
  apiBaseUrl,
  refreshToken,
  onReportFalsePositive,
  onQuickListRule,
}: Props) {
  const [search, setSearch] = useState("");
  const [verdict, setVerdict] = useState<Verdict | "">("");
  const [page, setPage] = useState(1);
  const [data, setData] = useState<ScanHistoryResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);
    fetchScanHistory(apiBaseUrl, { page, pageSize: 15, verdict, search })
      .then((res) => {
        if (active) setData(res);
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : "Failed to load scan history.");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [apiBaseUrl, page, verdict, search, refreshToken]);

  return (
    <div className="card">
      <div className="card-header">
        <h3 className="card-title">Scan History</h3>
        <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
          <input
            type="text"
            placeholder="Search URL or hostname..."
            value={search}
            onChange={(e) => {
              setPage(1);
              setSearch(e.target.value);
            }}
          />
          <select
            value={verdict}
            onChange={(e) => {
              setPage(1);
              setVerdict(e.target.value as Verdict | "");
            }}
          >
            <option value="">All verdicts</option>
            <option value="legitimate">Legitimate</option>
            <option value="suspicious">Suspicious</option>
            <option value="phishing">Phishing</option>
          </select>
        </div>
      </div>

      {error && <div className="alert-error">{error}</div>}
      {loading && !data ? (
        <div className="empty-state">Loading scan history...</div>
      ) : !data || data.items.length === 0 ? (
        <div className="empty-state">No scan records match your filters.</div>
      ) : (
        <>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>ID</th>
                  <th>URL</th>
                  <th>Verdict</th>
                  <th>Risk</th>
                  <th>Detection Reasons</th>
                  <th>Model</th>
                  <th>Timestamp</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {data.items.map((scan) => (
                  <tr key={scan.id}>
                    <td>#{scan.id}</td>
                    <td className="mono">{scan.normalized_url}</td>
                    <td>
                      <span className={`pill pill-${scan.verdict}`}>{scan.verdict}</span>
                      <div style={{ fontSize: 11, color: "#94a3b8", marginTop: 4 }}>
                        {scan.decision_source}
                        {scan.cached ? " · cached" : ""}
                      </div>
                    </td>
                    <td>{(scan.risk_score * 100).toFixed(1)}%</td>
                    <td style={{ maxWidth: 320 }}>
                      <ul style={{ margin: 0, paddingLeft: 16, fontSize: 12 }}>
                        {scan.reasons.slice(0, 3).map((r, i) => (
                          <li key={i}>{r}</li>
                        ))}
                      </ul>
                    </td>
                    <td className="mono">{scan.model_version}</td>
                    <td>{new Date(scan.created_at).toLocaleString()}</td>
                    <td>
                      <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                        {(scan.verdict === "phishing" || scan.verdict === "suspicious") && (
                          <button
                            type="button"
                            className="btn"
                            onClick={() => onReportFalsePositive(scan)}
                          >
                            Report FP
                          </button>
                        )}
                        <button
                          type="button"
                          className="btn"
                          onClick={() => onQuickListRule("allow", scan)}
                        >
                          Allow Domain
                        </button>
                        <button
                          type="button"
                          className="btn btn-danger"
                          onClick={() => onQuickListRule("block", scan)}
                        >
                          Block Domain
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="pagination">
            <span>
              Showing page {data.page} of {data.total_pages} ({data.total} total scans)
            </span>
            <div style={{ display: "flex", gap: 8 }}>
              <button
                type="button"
                className="btn"
                disabled={page <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
              >
                Previous
              </button>
              <button
                type="button"
                className="btn"
                disabled={page >= data.total_pages}
                onClick={() => setPage((p) => p + 1)}
              >
                Next
              </button>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
