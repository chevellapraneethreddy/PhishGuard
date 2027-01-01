import { useState } from "react";
import { Search } from "lucide-react";
import { checkUrl } from "../api";
import {
  formatDecisionSource,
  formatDisplayUrl,
  formatRiskScore,
  formatTimestamp,
  getVerdictPillClass,
  normalizeVerdict,
} from "../scanFormat";
import type { OverviewStatsResponse, URLCheckResponse } from "../types";

interface Props {
  apiBaseUrl: string;
  stats: OverviewStatsResponse | null;
  loading: boolean;
  onScanComplete: () => void;
}

export function OverviewSection({ apiBaseUrl, stats, loading, onScanComplete }: Props) {
  const [quickUrl, setQuickUrl] = useState("");
  const [checking, setChecking] = useState(false);
  const [quickResult, setQuickResult] = useState<URLCheckResponse | null>(null);
  const [quickError, setQuickError] = useState<string | null>(null);

  async function handleQuickCheck(e: React.FormEvent) {
    e.preventDefault();
    setQuickError(null);
    setQuickResult(null);
    if (!quickUrl.trim()) return;
    setChecking(true);
    try {
      const res = await checkUrl(apiBaseUrl, quickUrl.trim());
      setQuickResult(res);
      onScanComplete();
    } catch (err) {
      setQuickError(err instanceof Error ? err.message : "URL check failed.");
    } finally {
      setChecking(false);
    }
  }

  if (loading && !stats) {
    return <div className="card">Loading overview metrics from SQLite...</div>;
  }

  if (!stats) {
    return <div className="empty-state card">No overview statistics available.</div>;
  }

  const total = stats.total_scans || 1;
  const legitPct = (stats.legitimate_count / total) * 100;
  const suspPct = (stats.suspicious_count / total) * 100;
  const phishPct = (stats.phishing_count / total) * 100;

  return (
    <>
      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">Total URLs Scanned</div>
          <div className="kpi-value">{stats.total_scans}</div>
          <div className="kpi-sub">Recorded in SQLite scan_history</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Legitimate URLs</div>
          <div className="kpi-value" style={{ color: "#34d399" }}>
            {stats.legitimate_count}
          </div>
          <div className="kpi-sub">
            {stats.total_scans ? `${legitPct.toFixed(1)}% of scans` : "0%"}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Suspicious URLs</div>
          <div className="kpi-value" style={{ color: "#fbbf24" }}>
            {stats.suspicious_count}
          </div>
          <div className="kpi-sub">
            {stats.total_scans ? `${suspPct.toFixed(1)}% of scans` : "0%"}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Phishing URLs</div>
          <div className="kpi-value" style={{ color: "#f87171" }}>
            {stats.phishing_count}
          </div>
          <div className="kpi-sub">
            {stats.total_scans ? `${phishPct.toFixed(1)}% of scans` : "0%"}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">List Rules &amp; Reports</div>
          <div className="kpi-value">
            {stats.allow_list_count} / {stats.block_list_count}
          </div>
          <div className="kpi-sub">
            Allow / Block · {stats.pending_reports_count} pending FP reports
          </div>
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <h3 className="card-title">Live URL Check Console</h3>
        </div>
        <form onSubmit={handleQuickCheck} style={{ display: "flex", gap: 10 }}>
          <input
            type="text"
            style={{ flex: 1 }}
            placeholder="https://docs.python.org/3/library/urllib.parse.html"
            value={quickUrl}
            onChange={(e) => setQuickUrl(e.target.value)}
          />
          <button type="submit" className="btn btn-primary" disabled={checking}>
            <Search size={14} />
            {checking ? "Checking..." : "Check URL"}
          </button>
        </form>
        {quickError && (
          <div className="alert-error" style={{ marginTop: 12 }}>
            {quickError}
          </div>
        )}
        {quickResult && (
          <div
            style={{
              marginTop: 12,
              padding: 12,
              borderRadius: 8,
              background: "#020617",
              border: "1px solid #1e293b",
            }}
          >
            <div style={{ display: "flex", gap: 10, alignItems: "center", marginBottom: 6 }}>
              <span className={getVerdictPillClass(quickResult.verdict)}>
                {normalizeVerdict(quickResult.verdict)}
              </span>
              <strong>Risk: {formatRiskScore(quickResult.risk_score)}</strong>
              <span style={{ color: "#94a3b8", fontSize: 12 }}>
                Source: {formatDecisionSource(quickResult.decision_source, quickResult.cached)}
              </span>
            </div>
            <div className="mono" style={{ marginBottom: 6 }}>
              {formatDisplayUrl(quickResult.normalized_url, quickResult.url)}
            </div>
            <ul style={{ margin: 0, paddingLeft: 18, fontSize: 12, color: "#cbd5e1" }}>
              {quickResult.reasons.map((r, i) => (
                <li key={i}>{r}</li>
              ))}
            </ul>
          </div>
        )}
      </div>

      <div className="card">
        <div className="card-header">
          <h3 className="card-title">Verdict Distribution</h3>
        </div>
        <div className="dist-bar" aria-label="Verdict distribution">
          <div style={{ width: `${legitPct}%`, background: "#10b981" }} />
          <div style={{ width: `${suspPct}%`, background: "#f59e0b" }} />
          <div style={{ width: `${phishPct}%`, background: "#ef4444" }} />
        </div>
        <div style={{ display: "flex", gap: 18, fontSize: 12, color: "#94a3b8" }}>
          <span>Legitimate: {stats.legitimate_count}</span>
          <span>Suspicious: {stats.suspicious_count}</span>
          <span>Phishing: {stats.phishing_count}</span>
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <h3 className="card-title">Recent Scan Activity</h3>
        </div>
        {stats.recent_scans.length === 0 ? (
          <div className="empty-state">No scans recorded yet.</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>URL</th>
                  <th>Verdict</th>
                  <th>Risk Score</th>
                  <th>Source</th>
                  <th>Timestamp</th>
                </tr>
              </thead>
              <tbody>
                {stats.recent_scans.map((scan) => (
                  <tr key={scan.id}>
                    <td className="mono">{formatDisplayUrl(scan.normalized_url, scan.url)}</td>
                    <td>
                      <span className={getVerdictPillClass(scan.verdict)}>
                        {normalizeVerdict(scan.verdict)}
                      </span>
                    </td>
                    <td>{formatRiskScore(scan.risk_score)}</td>
                    <td>{formatDecisionSource(scan.decision_source, scan.cached)}</td>
                    <td>{formatTimestamp(scan.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </>
  );
}
