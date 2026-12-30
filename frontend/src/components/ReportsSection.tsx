import { useEffect, useState } from "react";
import { fetchReports, submitReport, updateReport } from "../api";
import type { FalsePositiveReport, ReportStatus } from "../types";

interface Props {
  apiBaseUrl: string;
  refreshToken: number;
  prefillUrl?: string;
  prefillScanId?: number | null;
  onClearPrefill?: () => void;
  onMutated: () => void;
}

export function ReportsSection({
  apiBaseUrl,
  refreshToken,
  prefillUrl,
  prefillScanId,
  onClearPrefill,
  onMutated,
}: Props) {
  const [statusFilter, setStatusFilter] = useState<ReportStatus | "">("");
  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(1);
  const [totalReports, setTotalReports] = useState(0);
  const [reports, setReports] = useState<FalsePositiveReport[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [reportUrl, setReportUrl] = useState(prefillUrl || "");
  const [reportReason, setReportReason] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const [notesById, setNotesById] = useState<Record<number, string>>({});

  useEffect(() => {
    if (prefillUrl) {
      setReportUrl(prefillUrl);
    }
  }, [prefillUrl]);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);
    fetchReports(apiBaseUrl, { status: statusFilter, page, pageSize: 15 })
      .then((res) => {
        if (active) {
          setReports(res.items);
          setTotalPages(res.total_pages);
          setTotalReports(res.total);
        }
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : "Failed to load reports.");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [apiBaseUrl, statusFilter, page, refreshToken]);

  async function handleSubmitReport(e: React.FormEvent) {
    e.preventDefault();
    if (!reportUrl.trim() || reportReason.trim().length < 3) return;
    setSubmitting(true);
    setError(null);
    try {
      await submitReport(apiBaseUrl, {
        url: reportUrl.trim(),
        reason: reportReason.trim(),
        scan_id: prefillScanId || null,
      });
      setReportUrl("");
      setReportReason("");
      onClearPrefill?.();
      onMutated();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to submit report.");
    } finally {
      setSubmitting(false);
    }
  }

  async function handleReview(
    report: FalsePositiveReport,
    nextStatus: ReportStatus,
    addToAllowList: boolean
  ) {
    setError(null);
    try {
      await updateReport(apiBaseUrl, report.id, {
        status: nextStatus,
        admin_notes: notesById[report.id] ?? report.admin_notes ?? undefined,
        add_to_allow_list: addToAllowList,
      });
      onMutated();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update report.");
    }
  }

  return (
    <>
      <div className="card">
        <div className="card-header">
          <h3 className="card-title">Submit False-Positive Report</h3>
        </div>
        <form onSubmit={handleSubmitReport} className="form-grid">
          <div className="field">
            <label htmlFor="fp-url">Flagged URL</label>
            <input
              id="fp-url"
              type="text"
              placeholder="https://www.paypal.com/signin"
              value={reportUrl}
              onChange={(e) => setReportUrl(e.target.value)}
              required
            />
          </div>
          <div className="field">
            <label htmlFor="fp-reason">Reason</label>
            <input
              id="fp-reason"
              type="text"
              placeholder="Official domain / verified service"
              value={reportReason}
              onChange={(e) => setReportReason(e.target.value)}
              minLength={3}
              required
            />
          </div>
          <div>
            <button type="submit" className="btn btn-primary" disabled={submitting}>
              {submitting ? "Submitting..." : "Submit Report"}
            </button>
          </div>
        </form>
      </div>

      <div className="card">
        <div className="card-header">
          <h3 className="card-title">False-Positive Reports ({totalReports})</h3>
          <select
            value={statusFilter}
            onChange={(e) => {
              setPage(1);
              setStatusFilter(e.target.value as ReportStatus | "");
            }}
          >
            <option value="">All statuses</option>
            <option value="pending">Pending</option>
            <option value="reviewed">Reviewed</option>
            <option value="resolved_allowlisted">Resolved (Allow-Listed)</option>
            <option value="dismissed">Dismissed</option>
          </select>
        </div>

        {error && (
          <div className="alert-error" style={{ marginBottom: 12 }}>
            {error}
          </div>
        )}

        {loading && reports.length === 0 ? (
          <div className="empty-state">Loading false-positive reports...</div>
        ) : reports.length === 0 ? (
          <div className="empty-state">No false-positive reports found.</div>
        ) : (
          <>
            <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>ID</th>
                  <th>URL</th>
                  <th>User Reason</th>
                  <th>Status</th>
                  <th>Submitted</th>
                  <th>Admin Review</th>
                </tr>
              </thead>
              <tbody>
                {reports.map((rep) => (
                  <tr key={rep.id}>
                    <td>#{rep.id}</td>
                    <td>
                      <div className="mono">{rep.normalized_url}</div>
                      <div style={{ fontSize: 11, color: "#94a3b8", marginTop: 4 }}>
                        Reported verdict: {rep.reported_verdict}
                      </div>
                    </td>
                    <td>{rep.reason}</td>
                    <td>
                      <span className={`pill pill-${rep.status}`}>{rep.status}</span>
                      {rep.admin_notes && (
                        <div style={{ fontSize: 11, color: "#94a3b8", marginTop: 4 }}>
                          Note: {rep.admin_notes}
                        </div>
                      )}
                    </td>
                    <td>{new Date(rep.created_at).toLocaleString()}</td>
                    <td style={{ minWidth: 240 }}>
                      <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                        <input
                          type="text"
                          placeholder="Admin review note..."
                          value={notesById[rep.id] ?? rep.admin_notes ?? ""}
                          onChange={(e) =>
                            setNotesById((prev) => ({ ...prev, [rep.id]: e.target.value }))
                          }
                        />
                        <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                          <button
                            type="button"
                            className="btn btn-primary"
                            onClick={() => handleReview(rep, "resolved_allowlisted", true)}
                          >
                            Allow-List &amp; Resolve
                          </button>
                          <button
                            type="button"
                            className="btn"
                            onClick={() => handleReview(rep, "reviewed", false)}
                          >
                            Mark Reviewed
                          </button>
                          <button
                            type="button"
                            className="btn btn-danger"
                            onClick={() => handleReview(rep, "dismissed", false)}
                          >
                            Dismiss
                          </button>
                        </div>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="pagination">
            <span>
              Showing page {page} of {totalPages} ({totalReports} total reports)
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
                disabled={page >= totalPages}
                onClick={() => setPage((p) => p + 1)}
              >
                Next
              </button>
            </div>
          </div>
          </>
        )}
      </div>
    </>
  );
}
