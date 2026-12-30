import type { ModelInfoResponse } from "../types";

interface Props {
  modelInfo: ModelInfoResponse | null;
  loading: boolean;
}

export function ModelInfoSection({ modelInfo, loading }: Props) {
  if (loading && !modelInfo) {
    return <div className="card">Loading model metadata...</div>;
  }

  if (!modelInfo) {
    return <div className="empty-state card">Model metadata unavailable.</div>;
  }

  const evalM = modelInfo.evaluation_metrics || {};
  const cvM = modelInfo.cv_metrics || {};
  const cm = evalM.confusion_matrix;

  return (
    <>
      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-label">Model Status</div>
          <div style={{ marginTop: 8 }}>
            <span className={`pill ${modelInfo.model_loaded ? "pill-online" : "pill-offline"}`}>
              {modelInfo.model_loaded ? "Loaded & Active" : "Not Loaded"}
            </span>
          </div>
          <div className="kpi-sub">{modelInfo.algorithm || "Unknown algorithm"}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Active Version</div>
          <div className="kpi-value" style={{ fontSize: 18 }}>
            {modelInfo.model_version || "None"}
          </div>
          <div className="kpi-sub">
            Trained:{" "}
            {modelInfo.trained_at_utc
              ? new Date(modelInfo.trained_at_utc).toLocaleString()
              : "Unknown"}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Held-Out Test F1</div>
          <div className="kpi-value" style={{ color: "#38bdf8" }}>
            {evalM.f1_score != null ? evalM.f1_score.toFixed(4) : "-"}
          </div>
          <div className="kpi-sub">
            Precision {evalM.precision?.toFixed(4) ?? "-"} · Recall{" "}
            {evalM.recall?.toFixed(4) ?? "-"}
          </div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">ROC-AUC</div>
          <div className="kpi-value">{evalM.roc_auc != null ? evalM.roc_auc.toFixed(4) : "-"}</div>
          <div className="kpi-sub">
            {evalM.test_samples ?? 0} test / {evalM.train_samples ?? 0} train rows
          </div>
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <h3 className="card-title">Held-Out Test Confusion Matrix &amp; CV Summary</h3>
        </div>
        <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(260px, 1fr))", gap: 18 }}>
          <div>
            {cm ? (
              <div className="matrix-grid">
                <div className="matrix-cell">
                  <div className="kpi-label">True Negative</div>
                  <div className="kpi-value" style={{ fontSize: 20, color: "#34d399" }}>
                    {cm.tn}
                  </div>
                </div>
                <div className="matrix-cell">
                  <div className="kpi-label">False Positive</div>
                  <div className="kpi-value" style={{ fontSize: 20, color: "#fbbf24" }}>
                    {cm.fp}
                  </div>
                </div>
                <div className="matrix-cell">
                  <div className="kpi-label">False Negative</div>
                  <div className="kpi-value" style={{ fontSize: 20, color: "#fbbf24" }}>
                    {cm.fn}
                  </div>
                </div>
                <div className="matrix-cell">
                  <div className="kpi-label">True Positive</div>
                  <div className="kpi-value" style={{ fontSize: 20, color: "#34d399" }}>
                    {cm.tp}
                  </div>
                </div>
              </div>
            ) : (
              <p style={{ color: "#94a3b8" }}>No confusion matrix recorded.</p>
            )}
          </div>
          <div>
            <p style={{ marginTop: 0, color: "#cbd5e1" }}>
              <strong>{cvM.cv_folds ?? 5}-Fold Group CV (Train Split Only):</strong>
            </p>
            <ul style={{ color: "#94a3b8", paddingLeft: 18 }}>
              <li>CV F1 Mean: {cvM.f1_mean?.toFixed(4) ?? "-"} (± {cvM.f1_std?.toFixed(4) ?? "-"})</li>
              <li>CV Precision Mean: {cvM.precision_mean?.toFixed(4) ?? "-"}</li>
              <li>CV Recall Mean: {cvM.recall_mean?.toFixed(4) ?? "-"}</li>
              <li>CV ROC-AUC Mean: {cvM.roc_auc_mean?.toFixed(4) ?? "-"}</li>
            </ul>
            <p style={{ color: "#94a3b8", fontSize: 12 }}>
              Decision Thresholds: suspicious ≥ {modelInfo.thresholds.suspicious ?? 0.4}, phishing ≥{" "}
              {modelInfo.thresholds.phishing ?? 0.7}
            </p>
          </div>
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <h3 className="card-title">
            Features ({modelInfo.feature_names.length}) &amp; Cache Telemetry
          </h3>
        </div>
        <div style={{ display: "flex", gap: 16, flexWrap: "wrap", marginBottom: 14, fontSize: 12 }}>
          <span>Cache Size: {modelInfo.cache_stats.size}</span>
          <span>Cache Hits: {modelInfo.cache_stats.hits}</span>
          <span>Cache Misses: {modelInfo.cache_stats.misses}</span>
          <span>Invalidations: {modelInfo.cache_stats.invalidations}</span>
        </div>
        <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
          {modelInfo.feature_names.map((feat) => (
            <span key={feat} className="pill pill-neutral mono">
              {feat}
            </span>
          ))}
        </div>
      </div>
    </>
  );
}
