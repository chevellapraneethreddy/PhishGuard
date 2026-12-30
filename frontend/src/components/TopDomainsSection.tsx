import { useEffect, useState } from "react";
import { fetchTopFlaggedDomains } from "../api";
import type { TopFlaggedDomainItem } from "../types";

interface Props {
  apiBaseUrl: string;
  refreshToken: number;
  onBlockDomain: (hostname: string) => void;
}

export function TopDomainsSection({ apiBaseUrl, refreshToken, onBlockDomain }: Props) {
  const [items, setItems] = useState<TopFlaggedDomainItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);
    fetchTopFlaggedDomains(apiBaseUrl, 15)
      .then((res) => {
        if (active) setItems(res.items);
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : "Failed to load top domains.");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [apiBaseUrl, refreshToken]);

  const maxCount = Math.max(1, ...items.map((i) => i.phishing_count));

  return (
    <div className="card">
      <div className="card-header">
        <h3 className="card-title">Top Flagged Domains</h3>
      </div>

      {error && <div className="alert-error">{error}</div>}
      {loading && items.length === 0 ? (
        <div className="empty-state">Aggregating flagged domains...</div>
      ) : items.length === 0 ? (
        <div className="empty-state">No phishing detections recorded yet.</div>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Hostname</th>
                <th>Phishing Count</th>
                <th>Suspicious</th>
                <th>Total Scans</th>
                <th>Avg Risk</th>
                <th>Last Seen</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {items.map((row) => (
                <tr key={row.hostname}>
                  <td className="mono">{row.hostname}</td>
                  <td>
                    <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                      <strong style={{ color: "#f87171", minWidth: 28 }}>
                        {row.phishing_count}
                      </strong>
                      <div
                        style={{
                          width: 110,
                          height: 8,
                          background: "#020617",
                          borderRadius: 999,
                          overflow: "hidden",
                        }}
                      >
                        <div
                          style={{
                            width: `${(row.phishing_count / maxCount) * 100}%`,
                            height: "100%",
                            background: "#ef4444",
                          }}
                        />
                      </div>
                    </div>
                  </td>
                  <td>{row.suspicious_count}</td>
                  <td>{row.total_scans}</td>
                  <td>{(row.avg_risk_score * 100).toFixed(1)}%</td>
                  <td>{new Date(row.last_seen_at).toLocaleString()}</td>
                  <td>
                    <button
                      type="button"
                      className="btn btn-danger"
                      onClick={() => onBlockDomain(row.hostname)}
                    >
                      Block Domain
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
