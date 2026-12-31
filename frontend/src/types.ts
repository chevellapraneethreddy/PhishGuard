export type Verdict = "legitimate" | "suspicious" | "phishing";
export type ReportStatus = "pending" | "reviewed" | "resolved_allowlisted" | "dismissed";

export interface HealthResponse {
  status: string;
  model_loaded: boolean;
  model_version: string | null;
  database_ok: boolean;
  auth_enabled?: boolean;
}

export interface URLCheckResponse {
  scan_id: number;
  url: string;
  normalized_url: string;
  hostname: string;
  verdict: Verdict;
  risk_score: number;
  model_version: string;
  reasons: string[];
  features: Record<string, number>;
  checked_at: string;
  decision_source: string;
  cached: boolean;
}

export interface ScanHistoryItem {
  id: number;
  url: string;
  normalized_url: string;
  hostname: string;
  verdict: Verdict;
  risk_score: number;
  model_version: string;
  reasons: string[];
  decision_source: string;
  cached: boolean;
  created_at: string;
}

export interface ScanHistoryResponse {
  items: ScanHistoryItem[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
}

export interface OverviewStatsResponse {
  total_scans: number;
  legitimate_count: number;
  suspicious_count: number;
  phishing_count: number;
  pending_reports_count: number;
  allow_list_count: number;
  block_list_count: number;
  recent_scans: ScanHistoryItem[];
}

export interface TopFlaggedDomainItem {
  hostname: string;
  phishing_count: number;
  suspicious_count: number;
  total_scans: number;
  avg_risk_score: number;
  last_seen_at: string;
}

export interface TopFlaggedDomainsResponse {
  items: TopFlaggedDomainItem[];
  total: number;
}

export interface ListEntry {
  id: number;
  list_type: "allow" | "block";
  entry_type: "url" | "domain";
  pattern: string;
  reason: string | null;
  created_at: string;
}

export interface ListEntriesResponse {
  items: ListEntry[];
  total: number;
}

export interface FalsePositiveReport {
  id: number;
  url: string;
  normalized_url: string;
  hostname: string;
  reported_verdict: string;
  scan_id: number | null;
  reason: string;
  status: ReportStatus;
  admin_notes: string | null;
  created_at: string;
  updated_at: string;
}

export interface FalsePositiveReportsResponse {
  items: FalsePositiveReport[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
}

export interface ModelInfoResponse {
  model_loaded: boolean;
  model_version: string | null;
  algorithm: string | null;
  trained_at_utc: string | null;
  thresholds: Record<string, number>;
  feature_names: string[];
  evaluation_metrics: {
    accuracy?: number;
    precision?: number;
    recall?: number;
    f1_score?: number;
    roc_auc?: number;
    test_samples?: number;
    train_samples?: number;
    confusion_matrix?: {
      labels: string[];
      matrix: number[][];
      tn: number;
      fp: number;
      fn: number;
      tp: number;
    };
  };
  cv_metrics: {
    cv_folds?: number;
    accuracy_mean?: number;
    precision_mean?: number;
    recall_mean?: number;
    f1_mean?: number;
    f1_std?: number;
    roc_auc_mean?: number;
  };
  cache_stats: {
    size: number;
    hits: number;
    misses: number;
    invalidations: number;
  };
}
