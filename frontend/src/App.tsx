import { useCallback, useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Cpu,
  History,
  ListChecks,
  RefreshCw,
  Shield,
  ShieldAlert,
} from "lucide-react";
import {
  ApiError,
  createListEntry,
  DASHBOARD_API_STORAGE_KEY,
  DEFAULT_API_BASE,
  fetchHealth,
  fetchModelInfo,
  fetchOverviewStats,
  getStoredAdminApiKey,
  resolveInitialApiBaseUrl,
  setStoredAdminApiKey,
  validateApiBaseUrl,
} from "./api";
import {
  canFetchProtectedSections,
  shouldPromptForAdminKeyBeforeFetch,
} from "./authGate";
import { ListsSection } from "./components/ListsSection";
import { ModelInfoSection } from "./components/ModelInfoSection";
import { OverviewSection } from "./components/OverviewSection";
import { ReportsSection } from "./components/ReportsSection";
import { ScanHistorySection } from "./components/ScanHistorySection";
import { TopDomainsSection } from "./components/TopDomainsSection";
import type {
  HealthResponse,
  ModelInfoResponse,
  OverviewStatsResponse,
  ScanHistoryItem,
} from "./types";

type TabId = "overview" | "history" | "domains" | "lists" | "reports" | "model";

export function App() {
  const [activeTab, setActiveTab] = useState<TabId>("overview");
  const [apiBaseUrl, setApiBaseUrl] = useState<string>(() => {
    const resolved = resolveInitialApiBaseUrl(
      localStorage.getItem(DASHBOARD_API_STORAGE_KEY),
      DEFAULT_API_BASE
    );
    if (resolved.recoveredFromInvalid) {
      localStorage.removeItem(DASHBOARD_API_STORAGE_KEY);
    }
    return resolved.apiBaseUrl;
  });
  const [apiDraft, setApiDraft] = useState(apiBaseUrl);
  const [adminKeyDraft, setAdminKeyDraft] = useState(() => getStoredAdminApiKey());
  const [authRequired, setAuthRequired] = useState(false);
  const [authVerified, setAuthVerified] = useState(false);
  const [refreshToken, setRefreshToken] = useState(0);

  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [overview, setOverview] = useState<OverviewStatsResponse | null>(null);
  const [modelInfo, setModelInfo] = useState<ModelInfoResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [globalError, setGlobalError] = useState<string | null>(null);
  const [bannerMsg, setBannerMsg] = useState<string | null>(null);

  const [prefillReportUrl, setPrefillReportUrl] = useState<string>("");
  const [prefillScanId, setPrefillScanId] = useState<number | null>(null);

  const triggerRefresh = useCallback(() => {
    setRefreshToken((t) => t + 1);
  }, []);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setGlobalError(null);
    setAuthRequired(false);
    setAuthVerified(false);

    fetchHealth(apiBaseUrl)
      .then(async (h) => {
        if (!active) return;
        setHealth(h);
        if (shouldPromptForAdminKeyBeforeFetch(h, getStoredAdminApiKey())) {
          setAuthRequired(true);
          setAuthVerified(false);
          setOverview(null);
          setModelInfo(null);
          setGlobalError(
            "Authentication required: Enter your admin API key to unlock the dashboard."
          );
          return;
        }
        const [ov, mi] = await Promise.all([
          fetchOverviewStats(apiBaseUrl),
          fetchModelInfo(apiBaseUrl),
        ]);
        if (!active) return;
        setOverview(ov);
        setModelInfo(mi);
        setAuthRequired(false);
        setAuthVerified(true);
      })
      .catch((err) => {
        if (!active) return;
        setAuthVerified(false);
        if (err instanceof ApiError && (err.status === 401 || err.status === 403)) {
          setAuthRequired(true);
          setOverview(null);
          setModelInfo(null);
          setGlobalError(`Authentication required: ${err.message}`);
          return;
        }
        setHealth(null);
        setOverview(null);
        setModelInfo(null);
        setGlobalError(
          err instanceof Error
            ? `Cannot reach PhishGuard backend (${err.message})`
            : "Cannot reach PhishGuard backend."
        );
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    return () => {
      active = false;
    };
  }, [apiBaseUrl, refreshToken]);

  function handleApplyApiUrl(e: React.FormEvent) {
    e.preventDefault();
    setBannerMsg(null);
    setGlobalError(null);
    try {
      const cleaned = validateApiBaseUrl(apiDraft);
      if (cleaned) {
        localStorage.setItem(DASHBOARD_API_STORAGE_KEY, cleaned);
      } else {
        localStorage.removeItem(DASHBOARD_API_STORAGE_KEY);
      }
      setApiDraft(cleaned);
      setApiBaseUrl(cleaned);
      setBannerMsg(
        cleaned
          ? `Connected dashboard API to ${cleaned}.`
          : "Using same-origin Nginx proxy for API requests."
      );
    } catch (err) {
      setGlobalError(err instanceof Error ? err.message : "Invalid API URL format.");
    }
  }

  function handleApplyAdminKey(e: React.FormEvent) {
    e.preventDefault();
    setBannerMsg(null);
    setGlobalError(null);
    setStoredAdminApiKey(adminKeyDraft);
    setAuthRequired(false);
    if (apiDraft !== apiBaseUrl) {
      try {
        const cleaned = validateApiBaseUrl(apiDraft);
        if (cleaned) {
          localStorage.setItem(DASHBOARD_API_STORAGE_KEY, cleaned);
        } else {
          localStorage.removeItem(DASHBOARD_API_STORAGE_KEY);
        }
        setApiDraft(cleaned);
        setApiBaseUrl(cleaned);
      } catch (err) {
        setGlobalError(err instanceof Error ? err.message : "Invalid API URL format.");
        return;
      }
    }
    triggerRefresh();
  }

  async function handleQuickListRule(listType: "allow" | "block", scan: ScanHistoryItem) {
    setBannerMsg(null);
    setGlobalError(null);
    try {
      await createListEntry(apiBaseUrl, {
        list_type: listType,
        entry_type: "domain",
        value: scan.hostname,
        reason: `Added from scan #${scan.id}`,
      });
      setBannerMsg(`Added ${scan.hostname} to ${listType} list.`);
      triggerRefresh();
    } catch (err) {
      setGlobalError(err instanceof Error ? err.message : "Failed to update list.");
    }
  }

  async function handleBlockDomain(hostname: string) {
    setBannerMsg(null);
    setGlobalError(null);
    try {
      await createListEntry(apiBaseUrl, {
        list_type: "block",
        entry_type: "domain",
        value: hostname,
        reason: "Blocked from Top Flagged Domains",
      });
      setBannerMsg(`Blocked domain ${hostname}.`);
      triggerRefresh();
    } catch (err) {
      setGlobalError(err instanceof Error ? err.message : "Failed to block domain.");
    }
  }

  function handleOpenReport(scan: ScanHistoryItem) {
    setPrefillReportUrl(scan.normalized_url);
    setPrefillScanId(scan.id);
    setActiveTab("reports");
  }

  const protectedSectionsReady = canFetchProtectedSections({
    health,
    authRequired,
    authVerified,
  });

  function renderLockedTabPlaceholder(sectionLabel: string) {
    if (loading) {
      return <div className="card">Verifying admin session for {sectionLabel}...</div>;
    }
    if (authRequired) {
      return (
        <div className="empty-state card">
          {sectionLabel} is locked until a valid Admin API Key is entered above.
        </div>
      );
    }
    return (
      <div className="empty-state card">
        {sectionLabel} is unavailable while the backend connection is offline.
      </div>
    );
  }

  const navItems: { id: TabId; label: string; icon: React.ReactNode; badge?: number }[] = [
    { id: "overview", label: "Overview", icon: <Activity size={16} /> },
    { id: "history", label: "Scan History", icon: <History size={16} /> },
    { id: "domains", label: "Top Flagged Domains", icon: <ShieldAlert size={16} /> },
    { id: "lists", label: "Allow / Block Lists", icon: <ListChecks size={16} /> },
    {
      id: "reports",
      label: "False-Positive Reports",
      icon: <AlertTriangle size={16} />,
      badge: overview?.pending_reports_count || undefined,
    },
    { id: "model", label: "Model Information", icon: <Cpu size={16} /> },
  ];

  const titles: Record<TabId, string> = {
    overview: "Security Overview",
    history: "URL Scan History",
    domains: "Top Flagged Domains",
    lists: "Allow & Block Lists",
    reports: "False-Positive Reports",
    model: "ML Model & Telemetry",
  };

  return (
    <div className="layout">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">
            <Shield size={20} />
          </div>
          <div>
            <h1 className="brand-title">PhishGuard</h1>
            <p className="brand-sub">Admin Console</p>
          </div>
        </div>

        <nav className="nav" aria-label="Dashboard Navigation">
          {navItems.map((item) => (
            <button
              key={item.id}
              type="button"
              className={`nav-btn ${activeTab === item.id ? "active" : ""}`}
              onClick={() => setActiveTab(item.id)}
            >
              {item.icon}
              <span>{item.label}</span>
              {item.badge != null && item.badge > 0 && (
                <span className="nav-badge">{item.badge}</span>
              )}
            </button>
          ))}
        </nav>

        <div className="sidebar-footer">
          <div style={{ marginBottom: 6, color: "#94a3b8" }}>Backend Status</div>
          {health && health.status === "ok" ? (
            <span className="pill pill-online">Online · {health.model_version}</span>
          ) : (
            <span className="pill pill-offline">Unavailable</span>
          )}
        </div>
      </aside>

      <div className="main-area">
        <header className="topbar">
          <h2 className="topbar-title">{titles[activeTab]}</h2>
          <div className="topbar-controls">
            <form onSubmit={handleApplyApiUrl} className="topbar-form">
              <div className="topbar-field">
                <label htmlFor="dashboard-api-url" className="topbar-label">
                  Backend URL
                </label>
                <input
                  id="dashboard-api-url"
                  name="backend_api_url"
                  aria-label="Backend API URL"
                  className="api-input"
                  type="text"
                  autoComplete="off"
                  spellCheck={false}
                  placeholder="Blank = same-origin proxy (or http://127.0.0.1:8001)"
                  value={apiDraft}
                  onChange={(e) => setApiDraft(e.target.value)}
                />
              </div>
              <button type="submit" className="btn">
                Connect
              </button>
            </form>
            <form onSubmit={handleApplyAdminKey} className="topbar-form">
              <div className="topbar-field">
                <label htmlFor="dashboard-admin-key" className="topbar-label">
                  Admin Key
                </label>
                <input
                  id="dashboard-admin-key"
                  name="admin_api_key"
                  aria-label="Admin API Key"
                  className="api-input"
                  style={{ width: 185 }}
                  type="password"
                  autoComplete="off"
                  placeholder="PHISHGUARD_ADMIN_API_KEY"
                  value={adminKeyDraft}
                  onChange={(e) => setAdminKeyDraft(e.target.value)}
                />
              </div>
              <button type="submit" className="btn btn-primary">
                Unlock
              </button>
            </form>
            <button type="button" className="btn" onClick={triggerRefresh}>
              <RefreshCw size={14} />
              Refresh
            </button>
          </div>
        </header>

        <main className="content">
          {globalError && <div className="alert-error">{globalError}</div>}
          {authRequired && (
            <div className="alert-info">
              Enter your configured <code>PHISHGUARD_ADMIN_API_KEY</code> in the top bar and click{" "}
              <strong>Unlock</strong>. The key is stored only in browser <code>sessionStorage</code>{" "}
              for this tab session.
            </div>
          )}
          {bannerMsg && <div className="alert-info">{bannerMsg}</div>}

          {activeTab === "overview" && (
            <OverviewSection
              apiBaseUrl={apiBaseUrl}
              stats={overview}
              loading={loading}
              onScanComplete={triggerRefresh}
            />
          )}
          {activeTab === "history" &&
            (protectedSectionsReady ? (
              <ScanHistorySection
                apiBaseUrl={apiBaseUrl}
                refreshToken={refreshToken}
                onReportFalsePositive={handleOpenReport}
                onQuickListRule={handleQuickListRule}
              />
            ) : (
              renderLockedTabPlaceholder("Scan History")
            ))}
          {activeTab === "domains" &&
            (protectedSectionsReady ? (
              <TopDomainsSection
                apiBaseUrl={apiBaseUrl}
                refreshToken={refreshToken}
                onBlockDomain={handleBlockDomain}
              />
            ) : (
              renderLockedTabPlaceholder("Top Flagged Domains")
            ))}
          {activeTab === "lists" &&
            (protectedSectionsReady ? (
              <ListsSection
                apiBaseUrl={apiBaseUrl}
                refreshToken={refreshToken}
                onMutated={triggerRefresh}
              />
            ) : (
              renderLockedTabPlaceholder("Allow & Block Lists")
            ))}
          {activeTab === "reports" &&
            (protectedSectionsReady ? (
              <ReportsSection
                apiBaseUrl={apiBaseUrl}
                refreshToken={refreshToken}
                prefillUrl={prefillReportUrl}
                prefillScanId={prefillScanId}
                onClearPrefill={() => {
                  setPrefillReportUrl("");
                  setPrefillScanId(null);
                }}
                onMutated={triggerRefresh}
              />
            ) : (
              renderLockedTabPlaceholder("False-Positive Reports")
            ))}
          {activeTab === "model" && (
            <ModelInfoSection modelInfo={modelInfo} loading={loading} />
          )}
        </main>
      </div>
    </div>
  );
}

export default App;
