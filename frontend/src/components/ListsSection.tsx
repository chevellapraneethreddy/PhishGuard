import { useEffect, useState } from "react";
import { Trash2 } from "lucide-react";
import { createListEntry, deleteListEntry, fetchListEntries } from "../api";
import type { ListEntry } from "../types";

interface Props {
  apiBaseUrl: string;
  refreshToken: number;
  onMutated: () => void;
}

export function ListsSection({ apiBaseUrl, refreshToken, onMutated }: Props) {
  const [filterType, setFilterType] = useState<"allow" | "block" | "">("");
  const [entries, setEntries] = useState<ListEntry[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [listType, setListType] = useState<"allow" | "block">("allow");
  const [entryType, setEntryType] = useState<"domain" | "url">("domain");
  const [value, setValue] = useState("");
  const [reason, setReason] = useState("");
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);
    fetchListEntries(apiBaseUrl, filterType)
      .then((res) => {
        if (active) setEntries(res.items);
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : "Failed to load rules.");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [apiBaseUrl, filterType, refreshToken]);

  async function handleAdd(e: React.FormEvent) {
    e.preventDefault();
    if (!value.trim()) return;
    setSubmitting(true);
    setError(null);
    try {
      await createListEntry(apiBaseUrl, {
        list_type: listType,
        entry_type: entryType,
        value: value.trim(),
        reason: reason.trim() || undefined,
      });
      setValue("");
      setReason("");
      onMutated();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to add list entry.");
    } finally {
      setSubmitting(false);
    }
  }

  async function handleDelete(id: number) {
    setError(null);
    try {
      await deleteListEntry(apiBaseUrl, id);
      onMutated();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete entry.");
    }
  }

  return (
    <>
      <div className="alert-info">
        <strong>Precedence Policy:</strong> Explicit <strong>Allow List</strong> rules always
        override conflicting Block List rules so trusted domains/URLs are never blocked. Adding or
        deleting a rule automatically invalidates matching cached predictions.
      </div>

      <div className="card">
        <div className="card-header">
          <h3 className="card-title">Add Allow / Block Rule</h3>
        </div>
        <form onSubmit={handleAdd} className="form-grid">
          <div className="field">
            <label htmlFor="rule-list-type">List Type</label>
            <select
              id="rule-list-type"
              value={listType}
              onChange={(e) => setListType(e.target.value as "allow" | "block")}
            >
              <option value="allow">Allow (Legitimate)</option>
              <option value="block">Block (Phishing)</option>
            </select>
          </div>
          <div className="field">
            <label htmlFor="rule-entry-type">Entry Type</label>
            <select
              id="rule-entry-type"
              value={entryType}
              onChange={(e) => setEntryType(e.target.value as "domain" | "url")}
            >
              <option value="domain">Domain</option>
              <option value="url">Exact URL</option>
            </select>
          </div>
          <div className="field">
            <label htmlFor="rule-value">
              {entryType === "domain" ? "Domain (e.g. paypal.com)" : "URL (https://...)"}
            </label>
            <input
              id="rule-value"
              type="text"
              placeholder={entryType === "domain" ? "paypal.com" : "https://example.com/login"}
              value={value}
              onChange={(e) => setValue(e.target.value)}
              required
            />
          </div>
          <div className="field">
            <label htmlFor="rule-reason">Reason (optional)</label>
            <input
              id="rule-reason"
              type="text"
              placeholder="Verified partner / campaign"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
            />
          </div>
          <div>
            <button type="submit" className="btn btn-primary" disabled={submitting}>
              {submitting ? "Saving..." : "Add Rule"}
            </button>
          </div>
        </form>
      </div>

      <div className="card">
        <div className="card-header">
          <h3 className="card-title">Configured Rules ({entries.length})</h3>
          <div style={{ display: "flex", gap: 8 }}>
            <button
              type="button"
              className={`btn ${filterType === "" ? "btn-primary" : ""}`}
              onClick={() => setFilterType("")}
            >
              All
            </button>
            <button
              type="button"
              className={`btn ${filterType === "allow" ? "btn-primary" : ""}`}
              onClick={() => setFilterType("allow")}
            >
              Allow List
            </button>
            <button
              type="button"
              className={`btn ${filterType === "block" ? "btn-primary" : ""}`}
              onClick={() => setFilterType("block")}
            >
              Block List
            </button>
          </div>
        </div>

        {error && (
          <div className="alert-error" style={{ marginBottom: 12 }}>
            {error}
          </div>
        )}

        {loading && entries.length === 0 ? (
          <div className="empty-state">Loading list rules...</div>
        ) : entries.length === 0 ? (
          <div className="empty-state">No allow or block list entries configured yet.</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>ID</th>
                  <th>List</th>
                  <th>Type</th>
                  <th>Pattern</th>
                  <th>Reason</th>
                  <th>Created</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {entries.map((item) => (
                  <tr key={item.id}>
                    <td>#{item.id}</td>
                    <td>
                      <span className={`pill pill-${item.list_type}`}>{item.list_type}</span>
                    </td>
                    <td>{item.entry_type}</td>
                    <td className="mono">{item.pattern}</td>
                    <td>{item.reason || "-"}</td>
                    <td>{new Date(item.created_at).toLocaleString()}</td>
                    <td>
                      <button
                        type="button"
                        className="btn btn-danger"
                        onClick={() => handleDelete(item.id)}
                      >
                        <Trash2 size={13} />
                        Remove
                      </button>
                    </td>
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
