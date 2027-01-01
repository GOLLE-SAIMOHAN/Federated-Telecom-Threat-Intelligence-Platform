import React, { useCallback, useEffect, useMemo, useState } from "react";

const API_BASE = (import.meta.env.VITE_API_URL || "http://localhost:5000")
  .replace(/\/+$/, "")
  .replace(/\/api$/i, "");

const threatTypes = ["ddos", "sms_phishing", "botnet", "signal_spoofing"];

const iconPaths = {
  alert: "M12 9v4m0 4h.01M10.3 3.9 2.9 17a2 2 0 0 0 1.7 3h14.8a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z",
  arrow: "M5 12h14m-7-7 7 7-7 7",
  check: "m5 12 4 4L19 6",
  copy: "M8 8V4h12v12h-4M4 8h12v12H4z",
  download: "M12 3v12m-5-5 5 5 5-5M5 20h14",
  globe: "M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20Zm-9-10h18M12 2a15 15 0 0 1 0 20m0-20a15 15 0 0 0 0 20",
  lock: "M5 11h14v10H5zM8 11V7a4 4 0 0 1 8 0v4",
  logout: "M10 17l5-5-5-5m5 5H3m9-9h7a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2h-7",
  menu: "M4 6h16M4 12h16M4 18h16",
  clock: "M12 8v4l3 2m6-2a9 9 0 1 1-18 0 9 9 0 0 1 18 0Z",
  mesh: "M12 3v5m0 8v5M3 12h5m8 0h5M5.6 5.6l3.5 3.5m5.8 5.8 3.5 3.5m0-12.8-3.5 3.5m-5.8 5.8-3.5 3.5",
  refresh: "M20 7v5h-5M4 17v-5h5m11-1a8 8 0 0 0-14.5-4L4 7m0 5a8 8 0 0 0 14.5 4L20 17",
  shield: "M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11Z",
  signal: "M2 12h4l3-9 6 18 3-9h4",
  sun: "M12 3v2m0 14v2m9-9h-2M5 12H3m15.36-6.36-1.42 1.42M7.06 16.94l-1.42 1.42m12.72 0-1.42-1.42M7.06 7.06 5.64 5.64M16 12a4 4 0 1 1-8 0 4 4 0 0 1 8 0Z",
  moon: "M20.9 13A8.5 8.5 0 0 1 11 3.1 8.5 8.5 0 1 0 20.9 13Z",
};

function Icon({ name, size = 18 }) {
  return (
    <svg
      aria-hidden="true"
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.7"
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <path d={iconPaths[name]} />
    </svg>
  );
}

function BrandEmblem({ size = 32 }) {
  return (
    <svg className="brand-emblem" width={size} height={size} viewBox="0 0 40 40" fill="none" aria-hidden="true">
      <rect x="1" y="1" width="38" height="38" rx="11" />
      <path d="M7 21h6l3.2-8 6.3 15 3.2-9H33" />
      <circle cx="29.5" cy="19" r="1.5" />
    </svg>
  );
}

function ThemeToggle({ theme, onToggle }) {
  const nextTheme = theme === "dark" ? "light" : "dark";
  return (
    <button className="theme-toggle" type="button" onClick={onToggle} aria-label={`Switch to ${nextTheme} mode`} title={`Switch to ${nextTheme} mode`}>
      <Icon name={theme === "dark" ? "sun" : "moon"} size={16} />
      <span>{theme === "dark" ? "Light" : "Dark"}</span>
    </button>
  );
}

async function fetchJson(path, { token, onUnauthorized, onHeaders, ...options } = {}) {
  let response;
  try {
    response = await fetch(`${API_BASE}${path}`, {
      ...options,
      headers: {
        Accept: "application/json",
        ...(options.body ? { "Content-Type": "application/json" } : {}),
        ...(options.headers ?? {}),
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
    });
  } catch {
    throw new Error(`Could not reach the backend at ${API_BASE}. Check the API URL and try again.`);
  }

  onHeaders?.(response.headers);
  let body = null;
  try {
    body = await response.json();
  } catch {
    body = null;
  }
  if (response.status === 401) onUnauthorized?.();
  if (!response.ok) {
    const error = new Error(body?.error || `The request failed (HTTP ${response.status}).`);
    error.status = response.status;
    throw error;
  }
  return body;
}

const privacyRules = [
  ["CREDENTIAL", /\bBearer\s+[A-Za-z0-9._~+/=-]+|\bsk-[A-Za-z0-9_-]{8,}\b|\beyJ[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]+){0,2}\b/gi],
  ["CREDENTIAL", /\b\d{4}\s?\d{4}\s?\d{4}\b|\b[A-Z]{5}\d{4}[A-Z]\b/gi],
  ["EMAIL", /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi],
  ["DEVICE_ID", /\b(?:IMSI|IMEI|subscriber(?:\s*id)?|device(?:\s*id)?)\s*[:=#-]?\s*\d{14,16}\b/gi],
  ["DEVICE_ID", /\b\d{15}\b/g],
  ["INTERNAL_IP", /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b/g],
  ["INTERNAL_HOST", /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:internal|local|corp|lan)\b/gi],
  ["PHONE", /(?<![A-Za-z0-9])\+?\d(?:[\s()-]*\d){9,14}(?![A-Za-z0-9])/g],
];

function previewPrivacy(value = "") {
  let preview = String(value);
  const findings = new Map();
  privacyRules.forEach(([category, pattern]) => {
    preview = preview.replace(new RegExp(pattern.source, pattern.flags), (match) => {
      if (category === "INTERNAL_IP" &&
        match.split(".").some((octet) => Number(octet) > 255)) return match;
      findings.set(category, (findings.get(category) ?? 0) + 1);
      return category === "INTERNAL_IP" || category === "INTERNAL_HOST"
        ? `[${category}]`
        : `[REDACTED_${category}]`;
    });
  });
  return {
    preview,
    redactionCount: [...findings.values()].reduce((total, count) => total + count, 0),
  };
}

function isAllowedPublicIPv4(value) {
  if (typeof value !== "string" ||
    !/^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(value)) {
    return false;
  }
  const octets = value.split(".").map(Number);
  if (octets.some((octet) => octet > 255)) return false;
  const [first, second] = octets;
  return !(first === 10 || (first === 172 && second >= 16 && second <= 31) ||
    (first === 192 && second === 168) || first === 127 || first === 0 ||
    (first === 169 && second === 254) || first >= 224);
}

function PrivacyPreview({ value }) {
  const result = previewPrivacy(value);
  const warning = result.redactionCount > 0;
  return (
    <div className="privacy-preview" role="status" style={{
      display: warning ? "block" : "inline-flex",
      alignItems: "center",
      marginTop: 6,
      padding: warning ? "7px 9px" : "3px 8px",
      border: warning ? "1px solid #b77900" : "1px solid #17633b",
      borderRadius: warning ? 8 : 999,
      backgroundColor: warning ? "#fff0c2" : "#17633b",
      color: warning ? "#664600" : "#ffffff",
      fontSize: 12,
    }}>
      <strong>
        Privacy Gate: {warning
          ? `${result.redactionCount} item(s) will be redacted`
          : "Clean"}
      </strong>
      {warning && (
        <div className="privacy-redacted-preview" style={{ marginTop: 4, overflowWrap: "anywhere" }}>
          Preview: {result.preview}
        </div>
      )}
    </div>
  );
}

function AuthGate() {
  const [session, setSession] = useState(null);
  const [theme, setTheme] = useState(() => {
    const savedTheme = localStorage.getItem("fti-theme");
    return savedTheme === "light" ? "light" : "dark";
  });
  const logout = useCallback(() => setSession(null), []);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem("fti-theme", theme);
  }, [theme]);

  const toggleTheme = useCallback(() => {
    setTheme((current) => current === "dark" ? "light" : "dark");
  }, []);

  if (!session) {
    return <LoginScreen onLogin={setSession} theme={theme} onToggleTheme={toggleTheme} />;
  }
  return <Dashboard token={session.token} role={session.role} onLogout={logout} theme={theme} onToggleTheme={toggleTheme} />;
}

function LoginScreen({ onLogin, theme, onToggleTheme }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function handleSubmit(event) {
    event.preventDefault();
    setError("");
    if (!username.trim() || !password) {
      setError("Enter your username and password to continue.");
      return;
    }

    setBusy(true);
    try {
      const response = await fetchJson("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({ username: username.trim(), password }),
      });
      if (!response?.token) {
        setError("The backend did not return a session token. Check its authentication configuration.");
        return;
      }
      onLogin({ token: response.token, role: response.role || "analyst" });
    } catch (requestError) {
      const message = requestError.message || "Sign-in failed. Please try again.";
      setError(
        /authentication is not configured/i.test(message)
          ? "Backend login is not configured. Check JWT_SECRET and SOC_USERS or DEMO_LOGIN_PASSWORD."
          : message,
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="login-page">
      <header className="login-utility">
        <a className="brand-lockup" href="#signin" aria-label="Federated Telecom Intelligence sign in">
          <BrandEmblem size={38} />
          <span><strong>FTI</strong><small>THREAT INTELLIGENCE</small></span>
        </a>
        <ThemeToggle theme={theme} onToggle={onToggleTheme} />
      </header>
      <div className="login-layout">
        <section className="login-card" id="signin">
          <div className="login-heading">
            <span className="eyebrow"><span className="status-dot operational" /> Zero-trust access</span>
            <h1>Secure sign in</h1>
            <p className="login-intro">Authenticate with your SOC credentials to access federated telemetry, alert triage, and shared threat intelligence.</p>
          </div>
          <form className="login-form" onSubmit={handleSubmit}>
            <label htmlFor="login-username">Email or username</label>
            <input
              id="login-username"
              autoComplete="username"
              autoFocus
              value={username}
              onChange={(event) => setUsername(event.target.value)}
              placeholder="analyst@operator.net"
            />
            <label htmlFor="login-password">Password</label>
            <input
              id="login-password"
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              placeholder="Enter your password"
            />
            {error && <p className="form-error" role="alert">{error}</p>}
            <button className="button button-primary login-submit" type="submit" disabled={busy}>
              {busy ? <span className="spinner" /> : <Icon name="lock" size={17} />}
              {busy ? "Authenticating" : "Continue securely"}
              {!busy && <Icon name="arrow" size={17} />}
            </button>
          </form>
          <div className="login-footnote">
            <Icon name="shield" size={15} />
            <span>Short-lived bearer session · Role verified by the backend</span>
          </div>
        </section>
        <aside className="login-aside">
          <div className="login-aside-copy">
            <span className="section-kicker">FEDERATED DEFENSE OPERATIONS</span>
            <h2>One signal.<br />Four operators.<br /><span>A stronger network.</span></h2>
            <p>Coordinate trusted threat response while keeping raw operator telemetry local.</p>
          </div>
          <OperatorMesh operators={[]} compact />
          <div className="aside-stats">
            <div><strong>04</strong><span>operator nodes</span></div>
            <div><strong>5G</strong><span>network focus</span></div>
            <div><strong>STIX 2.1</strong><span>open exchange</span></div>
          </div>
        </aside>
      </div>
    </main>
  );
}

function useBackendHealth() {
  const [health, setHealth] = useState({
    state: "checking",
    message: "Checking backend availability",
    checkedAt: null,
  });

  useEffect(() => {
    let stopped = false;
    let timer;
    let attempts = 0;

    async function check() {
      try {
        const response = await fetch(`${API_BASE}/api/health`, {
          headers: { Accept: "application/json" },
          cache: "no-store",
        });
        if (!response.ok) throw new Error("Backend health check failed");
        const body = await response.json();
        if (stopped) return;
        attempts = 0;
        setHealth({
          state: body.status === "ok" ? "online" : "degraded",
          message: body.status === "ok" ? "Backend operational" : "Backend is responding with a warning",
          checkedAt: new Date(),
        });
        timer = window.setTimeout(check, 20000);
      } catch {
        if (stopped) return;
        attempts += 1;
        setHealth({
          state: attempts < 4 ? "warming" : "offline",
          message: attempts < 4
            ? "Backend may be starting; retrying automatically"
            : "Backend unavailable; retrying automatically",
          checkedAt: new Date(),
        });
        timer = window.setTimeout(check, Math.min(30000, 1500 * 2 ** Math.min(attempts - 1, 4)));
      }
    }

    check();
    return () => {
      stopped = true;
      window.clearTimeout(timer);
    };
  }, []);

  return health;
}

function Dashboard({ token, role, onLogout, theme, onToggleTheme }) {
  const health = useBackendHealth();
  const [snapshot, setSnapshot] = useState({
    system: null,
    operators: null,
    threats: null,
    experiments: null,
    alerts: null,
    stix: null,
  });
  const [panelErrors, setPanelErrors] = useState({});
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [generatedAlerts, setGeneratedAlerts] = useState([]);
  const [generatedIndicators, setGeneratedIndicators] = useState([]);
  const [fetchAudits, setFetchAudits] = useState([]);
  const [fetchAuditError, setFetchAuditError] = useState("");
  const [activeView, setActiveView] = useState("overview");
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [selectedAlertId, setSelectedAlertId] = useState("");

  const api = useCallback(async (path, options = {}) => fetchJson(path, {
    ...options,
    token,
    onUnauthorized: onLogout,
  }), [token, onLogout]);

  const refreshFetchAudits = useCallback(async () => {
    try {
      const result = await api("/api/audit/fetches?limit=50");
      setFetchAudits(result.fetches ?? []);
      setFetchAuditError("");
    } catch (error) {
      setFetchAuditError(error.message || "Unable to load feed access records.");
    }
  }, [api]);

  function addMitigationToFeed(result) {
    const additions = [result?.course_of_action, result?.relationship].filter(Boolean);
    if (!additions.length) return;
    setSnapshot((current) => {
      const seen = new Set();
      const objects = [...additions, ...(current.stix?.objects ?? [])].filter((object) => {
        if (!object?.id || seen.has(object.id)) return false;
        seen.add(object.id);
        return true;
      });
      return { ...current, stix: { ...(current.stix ?? {}), objects } };
    });
  }

  const loadDashboard = useCallback(async () => {
    setRefreshing(true);
    const requests = [
      ["system", "/api/system/status"],
      ["operators", "/api/operators"],
      ["threats", "/api/threats?limit=50"],
      ["experiments", "/api/experiments"],
      ["alerts", "/api/alerts"],
      ["stix", "/api/stix/indicators"],
    ];
    const results = await Promise.allSettled(requests.map(([, path]) => api(path)));
    const updates = {};
    const errors = {};
    results.forEach((result, index) => {
      const key = requests[index][0];
      if (result.status === "fulfilled") updates[key] = result.value;
      else errors[key] = result.reason.message || "Unable to load this data.";
    });
    setSnapshot((previous) => ({ ...previous, ...updates }));
    setPanelErrors(errors);
    setLoading(false);
    setRefreshing(false);
  }, [api]);

  useEffect(() => {
    loadDashboard();
  }, [loadDashboard]);

  useEffect(() => {
    refreshFetchAudits();
  }, [refreshFetchAudits]);

  function addAnalysisResult(result) {
    setGeneratedAlerts((current) => [
      result.alert,
      ...current.filter((alert) => alert.alert_id !== result.alert.alert_id),
    ].slice(0, 100));
    setGeneratedIndicators((current) => [
      result.stix_indicator,
      ...current.filter((indicator) => indicator.id !== result.stix_indicator.id),
    ].slice(0, 100));
  }

  async function triageAlert(alertId, status, resolution) {
    const result = await api(`/api/alerts/${encodeURIComponent(alertId)}/triage`, {
      method: "POST",
      body: JSON.stringify({ status, ...(resolution ? { resolution } : {}) }),
    });
    if (result?.alert) {
      setGeneratedAlerts((current) => [
        result.alert,
        ...current.filter((alert) => alert.alert_id !== result.alert.alert_id),
      ].slice(0, 100));
      addMitigationToFeed(result);
    }
    return result?.alert;
  }

  async function verifyAlert(alertId, decision, note) {
    const result = await api(`/api/alerts/${encodeURIComponent(alertId)}/verify`, {
      method: "POST",
      body: JSON.stringify({ decision, ...(note ? { note } : {}) }),
    });
    if (result?.alert) {
      setGeneratedAlerts((current) => [
        result.alert,
        ...current.filter((alert) => alert.alert_id !== result.alert.alert_id),
      ].slice(0, 100));
      addMitigationToFeed(result);
    }
    return result?.alert;
  }

  const operators = useMemo(() => getOperatorNames(snapshot), [snapshot]);
  const historicalEvents = snapshot.threats?.threats ?? [];
  const historicalTotal = Number(
    snapshot.threats?.total ??
    snapshot.threats?.total_available_in_local_artifact ??
    historicalEvents.length,
  );
  const alerts = useMemo(() => {
    const seen = new Set();
    return [...generatedAlerts, ...(snapshot.alerts?.alerts ?? [])].filter((alert) => {
      if (!alert?.alert_id || seen.has(alert.alert_id)) return false;
      seen.add(alert.alert_id);
      return true;
    });
  }, [generatedAlerts, snapshot.alerts]);
  const totalAlerts = historicalTotal + alerts.length;
  const stixObjects = useMemo(() => {
    const seen = new Set();
    return [...generatedIndicators, ...(snapshot.stix?.objects ?? [])].filter((indicator) => {
      if (!indicator?.id || seen.has(indicator.id)) return false;
      seen.add(indicator.id);
      return true;
    });
  }, [generatedIndicators, snapshot.stix]);
  const indicators = useMemo(
    () => stixObjects.filter((object) => object.type === "indicator"),
    [stixObjects],
  );
  const roundCount = snapshot.system?.federated?.rounds ??
    snapshot.experiments?.federated?.iid?.configuration?.rounds;
  const operatorCards = useMemo(
    () => buildOperatorCards(snapshot, operators),
    [snapshot, operators],
  );
  const activeViewTitle = {
    overview: "Command overview",
    analyzer: "Threat analyzer",
    triage: "Alert triage & verification",
    stix: "STIX 2.1 exchange",
    network: "Federated network",
    audit: "Audit trail",
  }[activeView];
  const navigation = [
    { id: "overview", label: "Command overview", icon: "globe" },
    { id: "analyzer", label: "Threat analyzer", icon: "signal" },
    { id: "triage", label: "Alert triage", icon: "alert", count: alerts.length },
    { id: "stix", label: "STIX 2.1 exchange", icon: "shield" },
    { id: "network", label: "Federated network", icon: "mesh" },
    { id: "audit", label: "Audit trail", icon: "clock" },
  ];

  function openAlert(alertId) {
    setSelectedAlertId(alertId);
    setActiveView("triage");
  }

  return (
    <div className={`dashboard-shell ${sidebarCollapsed ? "sidebar-collapsed" : ""}`}>
      <aside className="sidebar">
        <div className="sidebar-head">
          <a className="brand-lockup" href="#workspace" aria-label="Federated Telecom Intelligence">
            <BrandEmblem />
            <span className="brand-copy"><strong>FTI</strong><small>SECURITY OPERATIONS</small></span>
          </a>
          <button className="sidebar-collapse" type="button" onClick={() => setSidebarCollapsed((value) => !value)} aria-label={sidebarCollapsed ? "Expand sidebar" : "Collapse sidebar"}>
            <Icon name="menu" size={17} />
          </button>
        </div>
        <div className="sidebar-label">WORKSPACE</div>
        <nav className="side-nav" aria-label="Dashboard sections">
          {navigation.map((item) => (
            <button
              className={`side-link ${activeView === item.id ? "active" : ""}`}
              type="button"
              key={item.id}
              onClick={() => setActiveView(item.id)}
              aria-current={activeView === item.id ? "page" : undefined}
              title={sidebarCollapsed ? item.label : undefined}
            >
              <span className="nav-icon"><Icon name={item.icon} /></span>
              <span className="nav-text">{item.label}</span>
              {item.count > 0 && <span className="nav-count">{item.count}</span>}
            </button>
          ))}
        </nav>
        <div className="sidebar-spacer" />
        <button className="sidebar-operator" type="button" onClick={() => setActiveView("network")}>
          <span className={`status-dot ${health.state === "online" ? "operational" : "warning"}`} />
          <span><strong>Federated network</strong><small>{operators.length || "—"} operators · {health.state === "online" ? "connected" : health.state}</small></span>
          <Icon name="arrow" size={14} />
        </button>
        <div className="sidebar-session">
          <span className="role-avatar">{String(role).slice(0, 1).toUpperCase()}</span>
          <span className="session-copy"><strong>{String(role).toUpperCase()}</strong><small>Authenticated session</small></span>
          <button className="sidebar-logout" type="button" onClick={onLogout} aria-label="Sign out" title="Sign out"><Icon name="logout" size={16} /></button>
        </div>
      </aside>

      <main className="main-content">
        <header className="top-header">
          <div className="top-context">
            <div className="mobile-brand"><BrandEmblem size={30} /><strong>FTI</strong></div>
            <div className={`health-status ${health.state}`}>
              <span className="health-light" />
              <span className="health-label">{health.state === "online" ? "Backend operational" : health.state === "checking" ? "Checking backend" : "Backend reconnecting"}</span>
              <span className="health-detail">{health.checkedAt ? `Updated ${health.checkedAt.toLocaleTimeString()}` : health.message}</span>
            </div>
          </div>
          <div className="top-actions">
            <span className="environment-pill"><span /> LIVE API</span>
            <span className={`role-badge role-${role}`}>{String(role).toUpperCase()}</span>
            <button className="button button-secondary refresh-button" onClick={loadDashboard} disabled={refreshing}>
              <Icon name="refresh" size={15} />{refreshing ? "Refreshing" : "Refresh data"}
            </button>
            <ThemeToggle theme={theme} onToggle={onToggleTheme} />
            <button className="icon-button logout-button" onClick={onLogout} title="Log out" aria-label="Log out">
              <Icon name="logout" size={16} /><span>Logout</span>
            </button>
          </div>
        </header>

        <div className="page-wrap" id="workspace">
          <section className="page-heading">
            <div>
              <div className="eyebrow"><span className="live-pulse" /> SECURITY OPERATIONS CENTER <span className="heading-separator">/</span> {activeViewTitle}</div>
              <h1>{activeViewTitle}</h1>
              <p>{getViewSubtitle(activeView)}</p>
            </div>
          </section>

          {activeView === "overview" && (
            <CommandOverview
              loading={loading}
              operators={operators}
              operatorCards={operatorCards}
              alerts={alerts}
              events={historicalEvents}
              totalAlerts={totalAlerts}
              indicators={indicators}
              roundCount={roundCount}
              experiments={snapshot.experiments}
              onNetwork={() => setActiveView("network")}
              onOpenAlert={openAlert}
            />
          )}
          {activeView === "analyzer" && (
            <ThreatAnalyzer api={api} onResult={addAnalysisResult} theme={theme} />
          )}
          {activeView === "triage" && (
            <AlertTriage
              alerts={alerts}
              events={historicalEvents}
              alertError={panelErrors.alerts}
              threatError={panelErrors.threats}
              role={role}
              selectedAlertId={selectedAlertId}
              onSelectAlert={setSelectedAlertId}
              onTriage={triageAlert}
              onVerify={verifyAlert}
            />
          )}
          {activeView === "stix" && (
            <StixFeed
              objects={stixObjects}
              alerts={alerts}
              error={panelErrors.stix}
              api={api}
              onRefresh={loadDashboard}
              refreshing={refreshing}
              onRefreshAudits={refreshFetchAudits}
            />
          )}
          {activeView === "network" && (
            <FederatedNetwork
              operators={operatorCards}
              roundCount={roundCount}
              experiments={snapshot.experiments}
            />
          )}
          {activeView === "audit" && (
            <AuditTrail
              alerts={alerts}
              fetchAudits={fetchAudits}
              fetchAuditError={fetchAuditError}
              onRefreshFetchAudits={refreshFetchAudits}
            />
          )}

          <footer className="page-footer">
            <span><BrandEmblem size={18} /> FEDERATED TELECOM THREAT INTELLIGENCE</span>
            <span>Zero-trust access · Operator data remains isolated</span>
          </footer>
        </div>
      </main>
    </div>
  );
}

function getViewSubtitle(view) {
  return {
    overview: "Live platform posture, federated connectivity, and priority response actions.",
    analyzer: "Score a signal, preserve analyst context, and create a signed STIX indicator.",
    triage: "Review alert evidence and complete maker-checker resolution workflows.",
    stix: "Inspect, verify, copy, and export shared STIX 2.1 intelligence.",
    network: "Operator participation, API-key isolation, and federated model status.",
    audit: "Chronological resolution and verification history from persisted alerts.",
  }[view];
}

function CommandOverview({
  loading,
  operators,
  operatorCards,
  alerts,
  events,
  totalAlerts,
  indicators,
  roundCount,
  experiments,
  onNetwork,
  onOpenAlert,
}) {
  return (
    <div className="view-stack">
      <section className="kpi-grid" aria-label="Platform overview">
        <KpiCard icon="globe" label="Active operators" value={loading && !operators.length ? "—" : String(operators.length).padStart(2, "0")} detail={operators.length ? operators.map(operatorCode).join("  ·  ") : "Waiting for operator data"} tone="mint" />
        <KpiCard icon="alert" label="Total alerts" value={loading ? "—" : totalAlerts.toLocaleString()} detail={`${events.length} threat events in current feed`} tone="amber" />
        <KpiCard icon="shield" label="Active STIX indicators" value={loading && !indicators.length ? "—" : indicators.length.toLocaleString()} detail="Indicator objects in STIX 2.1 feed" tone="blue" />
        <KpiCard icon="signal" label="Global model round" value={roundCount ? `R${roundCount}` : "—"} detail={roundCount ? "Federated model metadata" : "Awaiting model metadata"} tone="violet" />
      </section>

      <div className="overview-grid">
        <section className="panel graph-panel mesh-panel">
          <PanelHeading kicker="FEDERATED TOPOLOGY" title="Operator mesh" action={<button className="text-action" type="button" onClick={onNetwork}>Network details <Icon name="arrow" size={14} /></button>} />
          <OperatorMesh operators={operatorCards} onSelect={onNetwork} />
        </section>
        <section className="panel graph-panel">
          <PanelHeading kicker="MODEL PERFORMANCE" title="FedAvg convergence" />
          <FedAvgChart experiments={experiments} roundCount={roundCount} />
        </section>
        <section className="panel graph-panel">
          <PanelHeading kicker="LIVE SOC QUEUE" title="Attack telemetry" />
          <AttackTelemetry alerts={alerts} events={events} />
        </section>
        <section className="panel graph-panel priority-panel">
          <PanelHeading
            kicker="REQUIRES ATTENTION"
            title="Priority action queue"
            action={<button className="text-action" type="button" onClick={() => onOpenAlert(alerts[0]?.alert_id)}>Open triage <Icon name="arrow" size={14} /></button>}
          />
          <PriorityQueue alerts={alerts} onOpenAlert={onOpenAlert} />
        </section>
      </div>
    </div>
  );
}

function PanelHeading({ kicker, title, action }) {
  return (
    <div className="panel-heading">
      <div><span className="section-kicker">{kicker}</span><h2>{title}</h2></div>
      {action}
    </div>
  );
}

function OperatorMesh({ operators, compact = false, onSelect }) {
  const nodes = operators.length
    ? operators.slice(0, 4)
    : ["A", "B", "C", "D"].map((letter) => ({
      code: `OP-${letter}`,
      label: `Operator ${letter}`,
      state: "awaiting metadata",
      available: false,
    }));
  const positions = [
    { x: 116, y: 59 },
    { x: 484, y: 59 },
    { x: 116, y: 222 },
    { x: 484, y: 222 },
  ];
  const center = { x: 300, y: 140 };

  return (
    <div className={`mesh-visual ${compact ? "mesh-compact" : ""}`}>
      <svg viewBox="0 0 600 282" role="img" aria-label="Federated operator mesh with a central coordinator">
        <defs>
          <marker id="mesh-arrow" markerWidth="8" markerHeight="8" refX="6" refY="3" orient="auto">
            <path d="M0 0L6 3L0 6" className="mesh-arrowhead" />
          </marker>
        </defs>
        {nodes.map((node, index) => (
          <line
            key={`link-${node.code}`}
            x1={positions[index].x}
            y1={positions[index].y}
            x2={center.x + (positions[index].x < center.x ? -62 : 62)}
            y2={center.y + (positions[index].y < center.y ? -15 : 15)}
            className={`mesh-link ${node.available ? "is-live" : ""}`}
            markerEnd="url(#mesh-arrow)"
          />
        ))}
        <g className="mesh-center">
          <circle cx={center.x} cy={center.y} r="51" />
          <circle cx={center.x} cy={center.y} r="38" className="mesh-center-inner" />
          <text x={center.x} y={center.y - 2} textAnchor="middle">FTI</text>
          <text x={center.x} y={center.y + 14} textAnchor="middle" className="mesh-sub-label">COORDINATOR</text>
        </g>
        {nodes.map((node, index) => (
          <g
            className={`mesh-node ${node.available ? "is-live" : ""}`}
            key={node.code}
            role={onSelect ? "button" : undefined}
            tabIndex={onSelect ? 0 : undefined}
            onClick={onSelect}
            onKeyDown={(event) => {
              if (onSelect && (event.key === "Enter" || event.key === " ")) onSelect();
            }}
          >
            <rect x={positions[index].x - 53} y={positions[index].y - 25} width="106" height="50" rx="10" />
            <circle cx={positions[index].x - 35} cy={positions[index].y} r="4" />
            <text x={positions[index].x + 4} y={positions[index].y - 2} textAnchor="middle">{node.code}</text>
            {!compact && <text x={positions[index].x + 4} y={positions[index].y + 12} textAnchor="middle" className="mesh-sub-label">{node.state}</text>}
          </g>
        ))}
      </svg>
      {!compact && <div className="mesh-caption"><span className="legend-dot" /> Live operator metadata <span className="legend-dot muted-dot" /> Awaiting operator metadata</div>}
    </div>
  );
}

function FedAvgChart({ experiments, roundCount }) {
  const iid = experiments?.federated?.iid;
  const history = iid?.round_history ?? iid?.rounds_history ?? iid?.history ?? iid?.metrics_history;
  const liveValues = Array.isArray(history)
    ? history.map((point) => Number(
      typeof point === "number"
        ? point
        : point?.accuracy ?? point?.global_accuracy ?? point?.validation_accuracy,
    )).filter(Number.isFinite)
    : [];
  const hasHistory = liveValues.length > 1;
  const values = hasHistory ? liveValues : [0.28, 0.42, 0.38, 0.57, 0.61, 0.73, 0.69, 0.84];
  const max = Math.max(...values, 1);
  const min = Math.min(...values, 0);
  const points = values.map((value, index) => ({
    x: 42 + (index / Math.max(values.length - 1, 1)) * 516,
    y: 158 - ((value - min) / Math.max(max - min, 0.01)) * 106,
  }));
  const line = points.map((point) => `${point.x},${point.y}`).join(" ");
  const area = `42,170 ${line} 558,170`;

  return (
    <div className="chart-wrap">
      <div className="chart-meta"><span>GLOBAL ACCURACY</span><strong>{hasHistory ? `${Math.round(values.at(-1) * (values.at(-1) <= 1 ? 100 : 1))}%` : "—"}</strong></div>
      <svg className="chart-svg" viewBox="0 0 600 206" role="img" aria-label="FedAvg convergence chart">
        {[48, 87, 126, 165].map((y) => <line key={y} x1="42" y1={y} x2="558" y2={y} className="chart-gridline" />)}
        <polygon points={area} className="chart-area" />
        <polyline points={line} className="chart-line" />
        {points.map((point, index) => <circle key={index} cx={point.x} cy={point.y} r="3" className="chart-point" />)}
        <text x="42" y="192" className="chart-axis">{hasHistory ? "R1" : "Baseline"}</text>
        <text x="558" y="192" textAnchor="end" className="chart-axis">{hasHistory ? `R${roundCount ?? values.length}` : "Illustrative"}</text>
      </svg>
      <p className={`chart-note ${hasHistory ? "live-note" : ""}`}>
        {hasHistory ? "Live per-round history from backend metadata." : "Illustrative baseline metrics — no per-round history supplied by backend."}
      </p>
    </div>
  );
}

function AttackTelemetry({ alerts, events }) {
  const severities = ["critical", "high", "medium", "low"];
  const categories = new Map();
  [...alerts, ...events].forEach((item) => {
    const name = item.threat_type ?? item.attack_type ?? "Unclassified";
    const severity = String(item.severity ?? "unknown").toLowerCase();
    const values = categories.get(name) ?? Object.fromEntries(severities.map((key) => [key, 0]));
    if (severities.includes(severity)) values[severity] += 1;
    categories.set(name, values);
  });
  const rows = [...categories.entries()].slice(0, 5);
  const peak = Math.max(1, ...rows.map(([, values]) => severities.reduce((sum, severity) => sum + values[severity], 0)));

  if (!rows.length) return <div className="chart-empty">No alert or threat-feed telemetry is available yet.</div>;
  return (
    <div className="telemetry-chart">
      <svg viewBox={`0 0 650 ${rows.length * 43 + 16}`} role="img" aria-label="Attack telemetry stacked bars by threat type">
        {rows.map(([name, values], rowIndex) => {
          const y = rowIndex * 43 + 10;
          let x = 170;
          const segments = severities.map((severity) => {
            const width = values[severity] / peak * 395;
            const segment = { severity, x, width };
            x += width;
            return segment;
          });
          return (
            <g key={name}>
              <text x="0" y={y + 14} className="telemetry-label">{name.replaceAll("_", " ")}</text>
              {segments.map(({ severity, x: left, width }) => width > 0 && (
                <rect key={severity} x={left} y={y} width={Math.max(width, 2)} height="20" rx="3" className={`telemetry-segment ${severity}`} />
              ))}
              <text x="580" y={y + 14} textAnchor="end" className="telemetry-total">
                {severities.reduce((sum, severity) => sum + values[severity], 0)}
              </text>
            </g>
          );
        })}
      </svg>
      <div className="chart-legend">{severities.map((severity) => <span key={severity}><i className={`legend-square ${severity}`} />{severity}</span>)}</div>
    </div>
  );
}

function PriorityQueue({ alerts, onOpenAlert }) {
  const priority = { pending_verification: 0, new: 1, open: 1, acknowledged: 2, resolved: 3, false_positive: 4 };
  const items = [...alerts]
    .sort((left, right) =>
      (priority[left.status] ?? 5) - (priority[right.status] ?? 5) ||
      Number(right.risk_score ?? 0) - Number(left.risk_score ?? 0))
    .filter((alert) => !["resolved", "false_positive"].includes(alert.status))
    .slice(0, 4);

  if (!items.length) return <div className="chart-empty">No open alerts require immediate action.</div>;
  return (
    <div className="priority-list">
      {items.map((alert) => (
        <button className="priority-item" key={alert.alert_id} type="button" onClick={() => onOpenAlert(alert.alert_id)}>
          <span className={`priority-risk ${String(alert.severity ?? "unknown").toLowerCase()}`}>{alert.risk_score ?? "—"}</span>
          <span className="priority-copy"><strong>{alert.threat_type} <span>·</span> {alert.target}</strong><small>{alert.source_ip} · {String(alert.status ?? "new").replaceAll("_", " ")}</small></span>
          <Icon name="arrow" size={15} />
        </button>
      ))}
      <button className="queue-link" type="button" onClick={() => onOpenAlert(items[0]?.alert_id)}>View all alerts <Icon name="arrow" size={14} /></button>
    </div>
  );
}

function FederatedNetwork({ operators, roundCount, experiments }) {
  return (
    <div className="view-stack">
      <section className="operator-grid">
        {operators.map((operator) => (
          <article className="panel operator-card" key={operator.code}>
            <div className="operator-card-head">
              <BrandEmblem size={34} />
              <span className={`operator-status ${operator.available ? "operational" : "waiting"}`}>{operator.available ? "Metadata received" : "Awaiting metadata"}</span>
            </div>
            <p className="section-kicker">{operator.code}</p>
            <h2>{operator.label}</h2>
            <div className="operator-stat"><span>Threat events reported</span><strong>{operator.eventCount ?? "—"}</strong></div>
            <div className="operator-stat"><span>Observed attack types</span><strong>{operator.attackTypes?.length ?? "—"}</strong></div>
            <div className="isolation-note"><Icon name="lock" size={14} /><span>Operator API keys are validated independently; credentials are never shared in this view.</span></div>
          </article>
        ))}
      </section>
      <section className="panel graph-panel network-convergence">
        <PanelHeading kicker="FEDERATED MODEL" title={`Global round ${roundCount ? `R${roundCount}` : "—"}`} />
        <FedAvgChart experiments={experiments} roundCount={roundCount} />
      </section>
    </div>
  );
}

function AuditTrail({
  alerts,
  fetchAudits,
  fetchAuditError,
  onRefreshFetchAudits,
}) {
  const [view, setView] = useState("lifecycle");
  const rows = alerts.flatMap((alert) => {
    const entries = [{
      alert,
      action: "Alert created",
      actor: "Analyzer",
      timestamp: alert.created_at,
      status: alert.status ?? "new",
    }];
    if (alert.resolution?.submittedAt) {
      entries.push({
        alert,
        action: "Resolution proof submitted",
        actor: alert.resolution.submittedBy ?? "Analyst",
        timestamp: alert.resolution.submittedAt,
        status: alert.status,
      });
    }
    if (alert.resolution?.verifiedAt) {
      entries.push({
        alert,
        action: alert.status === "acknowledged" ? "Resolution rejected" : "Resolution verified",
        actor: alert.resolution.verifiedBy ?? "Admin",
        timestamp: alert.resolution.verifiedAt,
        status: alert.status,
      });
    } else if (alert.updated_at && alert.status !== "new") {
      entries.push({
        alert,
        action: `Status changed to ${String(alert.status).replaceAll("_", " ")}`,
        actor: "SOC operator",
        timestamp: alert.updated_at,
        status: alert.status,
      });
    }
    return entries;
  }).sort((left, right) => new Date(right.timestamp).getTime() - new Date(left.timestamp).getTime());

  return (
    <section className="panel audit-panel">
      <div className="panel-heading">
        <div className="panel-title-wrap">
          <span className="panel-icon panel-icon-blue"><Icon name="clock" /></span>
          <div><span className="section-kicker">CONTROL EVIDENCE</span><h2>Audit trail</h2></div>
        </div>
        <div className="card-actions">
          <button className={`button button-secondary ${view === "lifecycle" ? "active" : ""}`} type="button" onClick={() => setView("lifecycle")} aria-pressed={view === "lifecycle"}>Alert Lifecycle</button>
          <button className={`button button-secondary ${view === "fetches" ? "active" : ""}`} type="button" onClick={() => setView("fetches")} aria-pressed={view === "fetches"}>Feed Access Log</button>
          {view === "fetches" && <button className="subtle-action" type="button" onClick={onRefreshFetchAudits}><Icon name="refresh" size={14} />Refresh</button>}
        </div>
      </div>
      {view === "lifecycle" && !rows.length ? (
        <div className="empty-state"><Icon name="clock" size={20} /><strong>No alert lifecycle records yet</strong><span>Persisted alert and verification activity will appear here.</span></div>
      ) : view === "lifecycle" ? (
        <div className="table-scroll">
          <table className="data-table audit-table">
            <thead><tr><th>Time</th><th>Action</th><th>Actor</th><th>Alert</th><th>Status</th><th>Evidence / STIX linkage</th></tr></thead>
            <tbody>
              {rows.map((row, index) => (
                <tr key={`${row.alert.alert_id}-${row.action}-${index}`}>
                  <td className="mono">{row.timestamp ? new Date(row.timestamp).toLocaleString() : "—"}</td>
                  <td>{row.action}</td>
                  <td>{row.actor}</td>
                  <td className="mono">{row.alert.alert_id}</td>
                  <td><StatusBadge status={row.status} /></td>
                  <td className="audit-evidence">{row.alert.resolution?.evidenceRef ?? "—"}{row.alert.stix_indicator_id && <small>{row.alert.stix_indicator_id}</small>}{row.alert.resolution?.verificationNote && <small>{row.alert.resolution.verificationNote}</small>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : fetchAuditError ? (
        <div className="panel-warning" role="alert"><Icon name="alert" size={15} />{fetchAuditError}</div>
      ) : !fetchAudits.length ? (
        <div className="empty-state"><Icon name="clock" size={20} /><strong>No feed access records yet</strong><span>Authenticated TAXII pulls, bundle exports, and signature checks will appear here.</span></div>
      ) : (
        <div className="table-scroll">
          <table className="data-table audit-table">
            <thead><tr><th>Time</th><th>Channel</th><th>Operator</th><th>Auth</th><th>Collection / endpoint</th><th>Returned</th><th>Withheld (TLP)</th><th>Retention</th></tr></thead>
            <tbody>
              {fetchAudits.map((record) => {
                const channel = record.channel === "taxii2" ? "TAXII 2.1" :
                  record.channel === "stix_bundle_export" ? "Bundle Export" : "Signature Check";
                return (
                  <tr key={record.id}>
                    <td className="mono">{record.timestamp ? new Date(record.timestamp).toLocaleString() : "—"}</td>
                    <td><span className="indicator-type">{channel}</span></td>
                    <td className="mono">{record.requesterOperatorId}</td>
                    <td>{record.authMethod === "operator_key" ? "Operator key" : "JWT"}</td>
                    <td className="mono">{record.collectionId ?? record.endpoint}</td>
                    <td>{record.returnedCount}</td>
                    <td>{record.blockedCount}</td>
                    <td><span className="panel-footnote">DPDP 1-yr log retention</span></td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function buildOperatorCards(snapshot, names) {
  const records = snapshot.operators?.operators ?? [];
  return ["A", "B", "C", "D"].map((letter, index) => {
    const code = `OP-${letter}`;
    const name = names.find((operator, operatorIndex) => operatorCode(operator, operatorIndex) === code);
    const record = records.find((operator, operatorIndex) => {
      const recordName = operator?.name ?? operator?.operator ?? operator?.id ?? operator;
      return operatorCode(recordName, operatorIndex) === code;
    });
    return {
      code,
      label: name ?? record?.name ?? record?.operator ?? `Operator ${letter}`,
      available: Boolean(name || record),
      state: record?.status ?? (record?.event_count ? "telemetry present" : name || record ? "registered" : "awaiting metadata"),
      eventCount: record?.event_count,
      attackTypes: record?.attack_types ?? [],
    };
  });
}

function getOperatorNames(snapshot) {
  const clientNames = snapshot.system?.federated?.clients;
  const source = Array.isArray(clientNames) && clientNames.length
    ? clientNames
    : snapshot.operators?.operators ?? [];
  return [...new Set(source.map((operator) => {
    if (typeof operator === "string") return operator;
    return operator?.name ?? operator?.operator ?? operator?.id ?? "";
  }).filter(Boolean))];
}

function operatorCode(operator, index) {
  const match = String(operator).match(/operator[\s_-]*([a-d])/i);
  return match ? `OP-${match[1].toUpperCase()}` : `OP-${String.fromCharCode(65 + index)}`;
}

function KpiCard({ icon, label, value, detail, tone }) {
  return (
    <article className={`kpi-card tone-${tone}`}>
      <div className="kpi-top"><span className="kpi-icon"><Icon name={icon} size={18} /></span><span className="kpi-label">{label}</span></div>
      <div className="kpi-value">{value}</div>
      <div className="kpi-detail">{detail}</div>
      <span className="kpi-glow" />
    </article>
  );
}

function ThreatAnalyzer({ api, onResult, theme }) {
  const [form, setForm] = useState({
    source_ip: "198.51.100.23",
    target: "core-network-gateway",
    threat_type: "ddos",
    payload: "High-volume signaling requests observed across multiple cells.",
  });
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState(false);

  function updateField(event) {
    setForm((current) => ({ ...current, [event.target.name]: event.target.value }));
  }

  async function analyze(event) {
    event.preventDefault();
    if (!isAllowedPublicIPv4(form.source_ip)) {
      setError("Enter a valid public IPv4 address — phone numbers and internal IPs are blocked.");
      return;
    }
    setError("");
    setResult(null);
    setBusy(true);
    try {
      const response = await api("/api/threats/analyze", {
        method: "POST",
        body: JSON.stringify(form),
      });
      setResult(response);
      onResult(response);
    } catch (requestError) {
      setError(requestError.message || "The threat analysis request failed.");
    } finally {
      setBusy(false);
    }
  }

  async function copyIndicator() {
    if (!result?.stix_indicator) return;
    try {
      await navigator.clipboard.writeText(JSON.stringify(result.stix_indicator, null, 2));
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setError("Clipboard access is unavailable in this browser.");
    }
  }

  const previewRisk = {
    ddos: 82,
    sms_phishing: 76,
    botnet: 88,
    signal_spoofing: 55,
  }[form.threat_type] ?? 50;
  const sourceIpValid = isAllowedPublicIPv4(form.source_ip);
  const sanitizedTarget = previewPrivacy(form.target.trim());
  const sanitizedPayload = previewPrivacy(form.payload);
  const hasPreviewRedactions = sanitizedTarget.redactionCount + sanitizedPayload.redactionCount > 0;

  return (
    <div className="analyzer-layout">
    <section className="panel analyzer-panel" id="analyzer">
      <div className="panel-heading">
        <div className="panel-title-wrap">
          <span className="panel-icon panel-icon-mint"><Icon name="signal" /></span>
          <div><span className="section-kicker">LIVE TEST</span><h2>Interactive threat analyzer</h2></div>
        </div>
        <span className="method-pill">POST /threats/analyze</span>
      </div>
      <p className="panel-description">Submit a signal to score risk deterministically and generate a triage-ready alert with a signed STIX indicator.</p>

      <form className="analyzer-form" onSubmit={analyze}>
        <div className="form-row">
          <label>Source IP
            <input name="source_ip" value={form.source_ip} onChange={updateField} required maxLength={45} placeholder="203.0.113.10" />
            {!sourceIpValid && <span className="field-error" role="alert" style={{
              display: "block",
              marginTop: 4,
              color: theme === "dark" ? "#ff9d9d" : "#a12222",
              fontSize: 12,
            }}>Enter a valid public IPv4 address — phone numbers and internal IPs are blocked.</span>}
            <PrivacyPreview value={form.source_ip} />
          </label>
          <label>Threat type
            <select name="threat_type" value={form.threat_type} onChange={updateField}>
              {threatTypes.map((type) => <option value={type} key={type}>{type.replaceAll("_", " ")}</option>)}
            </select>
          </label>
        </div>
        <label>Target
          <input name="target" value={form.target} onChange={updateField} required maxLength={2048} placeholder="e.g. signaling gateway" />
          <PrivacyPreview value={form.target} />
        </label>
        <label>Payload / analyst context
          <textarea name="payload" value={form.payload} onChange={updateField} rows="3" placeholder="Describe the observed activity..." />
          <PrivacyPreview value={form.payload} />
        </label>
        {error && <div className="inline-error" role="alert"><Icon name="alert" size={16} />{error}</div>}
        <button className="button button-primary analyze-button" type="submit" disabled={busy || !sourceIpValid}>
          {busy ? <span className="spinner" /> : <Icon name="signal" size={17} />}
          {busy ? "Analyzing signal" : "Analyze threat"}
          {!busy && <Icon name="arrow" size={17} />}
        </button>
      </form>

      {result && (
        <div className="analysis-result" aria-live="polite">
          <div className="result-topline"><span className="result-status"><span className="tiny-dot" /> ANALYSIS COMPLETE</span><span className={`severity-pill ${result.alert.severity}`}>{result.alert.severity}</span></div>
          <div className="risk-summary">
            <div className="risk-ring" style={{ "--risk": `${result.alert.risk_score}%` }}><strong>{result.alert.risk_score}</strong><span>RISK</span></div>
            <div><span className="result-label">Generated alert</span><strong className="result-id">{result.alert.alert_id}</strong><span className="result-sub">{result.alert.threat_type} · {result.alert.target}</span></div>
          </div>
          <div className="indicator-output-heading"><span>STIX 2.1 INDICATOR</span><button className="text-action" onClick={copyIndicator} type="button"><Icon name={copied ? "check" : "copy"} size={14} />{copied ? "Copied" : "Copy JSON"}</button></div>
          <pre className="json-preview">{JSON.stringify(result.stix_indicator, null, 2)}</pre>
          <p className="signature-note"><Icon name="shield" size={14} /> Detached HMAC-SHA-256 signature generated for this indicator.</p>
        </div>
      )}
    </section>
    <aside className="panel analyzer-preview">
      <PanelHeading kicker="CLIENT-SIDE PREVIEW" title="Signal context" />
      <p className="panel-description">A local preflight view only. The backend remains authoritative for scoring and alert creation.</p>
      <div className="preview-risk">
        <div className="preview-ring-svg" role="img" aria-label={`Risk estimate ${previewRisk} percent`} style={{
          position: "relative",
          width: 92,
          height: 92,
          flex: "0 0 92px",
          display: "grid",
          placeItems: "center",
        }}>
          <svg viewBox="0 0 100 100" aria-hidden="true" style={{ position: "absolute", inset: 0, width: "100%", height: "100%" }}>
            <circle cx="50" cy="50" r="43" fill="none" stroke={theme === "dark" ? "#46515c" : "#d6dde2"} strokeWidth="3" />
            <circle
              cx="50"
              cy="50"
              r="43"
              fill="none"
              stroke={theme === "dark" ? "#66e0b0" : "#147d58"}
              strokeWidth="3"
              strokeLinecap="round"
              strokeDasharray={`${2 * Math.PI * 43}`}
              strokeDashoffset={`${2 * Math.PI * 43 * (1 - previewRisk / 100)}`}
              transform="rotate(-90 50 50)"
            />
          </svg>
          <span style={{ position: "relative", zIndex: 1, display: "grid", justifyItems: "center", gap: 2 }}>
            <strong style={{ fontSize: 22, lineHeight: 1 }}>{previewRisk}</strong>
            <small style={{ fontSize: 9, letterSpacing: "0.08em" }}>EST.</small>
          </span>
        </div>
        <div><span className="section-kicker">RISK INDICATOR</span><strong>{form.threat_type.replaceAll("_", " ")}</strong><small>Deterministic server scoring runs on submit.</small></div>
      </div>
      <div className="preview-detail"><span>Source IP</span><code>{form.source_ip || "—"}</code></div>
      <div className="preview-detail"><span>Target</span><strong>{sanitizedTarget.preview || "—"}</strong></div>
      <div className="preview-detail"><span>Payload / analyst context</span><strong>{form.payload.length.toLocaleString()} characters</strong></div>
      <div className="preview-payload" style={{
        color: theme === "dark" ? "#e8edf3" : "#27343b",
        backgroundColor: theme === "dark" ? "#202b35" : "#f3f6f8",
      }}>
        {hasPreviewRedactions && <small className="preview-sanitized-caption">Preview shows sanitized output</small>}
        {sanitizedPayload.preview || "Payload context preview appears here as you type."}
      </div>
      <div className="preview-stix">
        <div className="section-kicker">STIX 2.1 INDICATOR PREVIEW</div>
        {result?.stix_indicator ? (
          <pre className="json-preview">{JSON.stringify(result.stix_indicator, null, 2)}</pre>
        ) : (
          <div className="preview-empty">Run analysis to create a signed indicator for this signal.</div>
        )}
      </div>
    </aside>
    </div>
  );
}

function AlertTriage({
  alerts,
  events,
  alertError,
  threatError,
  role,
  selectedAlertId,
  onSelectAlert,
  onTriage,
  onVerify,
}) {
  const [pending, setPending] = useState("");
  const [actionError, setActionError] = useState("");
  const [notice, setNotice] = useState("");
  const [resolutionAlertId, setResolutionAlertId] = useState("");
  const [drawerAlertId, setDrawerAlertId] = useState(selectedAlertId);
  const [statusFilter, setStatusFilter] = useState("all");
  const [sortField, setSortField] = useState("created_at");
  const [sortDirection, setSortDirection] = useState("desc");
  const [verificationNote, setVerificationNote] = useState("");
  const [resolutionDraft, setResolutionDraft] = useState({
    actionType: "Other",
    remediationSteps: "",
    evidenceRef: "",
    tlpLevel: "TLP:GREEN",
    shareAnonymized: true,
  });
  useEffect(() => {
    if (selectedAlertId) setDrawerAlertId(selectedAlertId);
  }, [selectedAlertId]);
  const selectedAlert = alerts.find((alert) => alert.alert_id === drawerAlertId);
  const visibleAlerts = useMemo(() => {
    const filtered = alerts.filter((alert) => {
      if (statusFilter === "all") return true;
      if (statusFilter === "open") return ["new", "open"].includes(alert.status);
      return alert.status === statusFilter;
    });
    return filtered.sort((left, right) => {
      const leftValue = sortField === "created_at"
        ? new Date(left.created_at).getTime()
        : sortField === "risk_score"
          ? Number(left.risk_score ?? 0)
          : String(left[sortField] ?? "").toLowerCase();
      const rightValue = sortField === "created_at"
        ? new Date(right.created_at).getTime()
        : sortField === "risk_score"
          ? Number(right.risk_score ?? 0)
          : String(right[sortField] ?? "").toLowerCase();
      const comparison = typeof leftValue === "number"
        ? leftValue - rightValue
        : leftValue.localeCompare(rightValue);
      return sortDirection === "asc" ? comparison : -comparison;
    });
  }, [alerts, statusFilter, sortField, sortDirection]);

  function openResolutionForm(alert) {
    const threatType = String(alert.threat_type ?? "").toLowerCase();
    let actionType = "Other";
    let remediationSteps = "Investigate the affected source and apply the appropriate containment controls.";
    if (threatType.includes("ddos")) {
      actionType = "Rate Limit Applied";
      remediationSteps = "Apply rate limiting at the network edge and block the malicious source IP.";
    } else if (threatType.includes("smish") || threatType.includes("sms") || threatType.includes("phish")) {
      remediationSteps = "Apply an SMSC sender filter and block the identified malicious sender.";
    } else if (threatType.includes("botnet")) {
      actionType = "DNS Sinkholed";
      remediationSteps = "Sinkhole the botnet domains in DNS and block associated command-and-control traffic.";
    }
    setResolutionDraft({
      actionType,
      remediationSteps,
      evidenceRef: "",
      tlpLevel: "TLP:GREEN",
      shareAnonymized: true,
    });
    setResolutionAlertId(alert.alert_id);
    setVerificationNote("");
    setActionError("");
    setNotice("");
  }

  function openDrawer(alertId) {
    setDrawerAlertId(alertId);
    onSelectAlert?.(alertId);
    setResolutionAlertId("");
    setActionError("");
  }

  function closeDrawer() {
    setDrawerAlertId("");
    onSelectAlert?.("");
    setResolutionAlertId("");
    setActionError("");
  }

  function toggleSort(field) {
    if (sortField === field) setSortDirection((current) => current === "asc" ? "desc" : "asc");
    else {
      setSortField(field);
      setSortDirection(field === "created_at" || field === "risk_score" ? "desc" : "asc");
    }
  }

  async function changeStatus(alertId, status, resolution) {
    setPending(`${alertId}:${status}`);
    setActionError("");
    setNotice("");
    try {
      const alert = await onTriage(alertId, status, resolution);
      setNotice(`Alert ${alertId.slice(0, 8)} marked ${(alert?.status ?? status).replaceAll("_", " ")}.`);
      setResolutionAlertId("");
    } catch (requestError) {
      setActionError(requestError.message || "Unable to update this alert.");
    } finally {
      setPending("");
    }
  }

  async function submitResolution(event, alert) {
    event.preventDefault();
    await changeStatus(alert.alert_id, "resolved", resolutionDraft);
  }

  async function verifyResolution(alert, decision) {
    setPending(`${alert.alert_id}:${decision}`);
    setActionError("");
    setNotice("");
    try {
      await onVerify(alert.alert_id, decision, verificationNote.trim() || undefined);
      setNotice(`Alert ${alert.alert_id.slice(0, 8)} ${decision === "approve" ? "verified and closed" : "returned for remediation"}.`);
    } catch (requestError) {
      setActionError(requestError.message || "Unable to verify this resolution.");
    } finally {
      setPending("");
    }
  }

  return (
    <>
      <section className="panel triage-panel" id="alerts">
        <div className="panel-heading">
          <div><span className="section-kicker">MAKER-CHECKER QUEUE</span><h2>Alert triage & verification</h2></div>
          <span className="queue-count">{alerts.length.toLocaleString()} <small>persisted alerts</small></span>
        </div>
        <div className="triage-toolbar">
          <div className="filter-control">
            <label htmlFor="alert-status-filter">Status</label>
            <select id="alert-status-filter" value={statusFilter} onChange={(event) => setStatusFilter(event.target.value)}>
              <option value="all">All statuses</option>
              <option value="open">Open</option>
              <option value="acknowledged">Acknowledged</option>
              <option value="pending_verification">Pending verification</option>
              <option value="resolved">Resolved</option>
              <option value="false_positive">False positive</option>
            </select>
          </div>
          <div className="table-summary"><strong>{visibleAlerts.length}</strong> of {alerts.length.toLocaleString()} alerts</div>
        </div>
        {alertError && <div className="panel-warning"><Icon name="alert" size={15} />Alert list: {alertError}</div>}
        {threatError && <div className="panel-warning"><Icon name="alert" size={15} />Threat feed: {threatError}</div>}
        {actionError && <div className="inline-error" role="alert">{actionError}</div>}
        {notice && <div className="inline-success" role="status"><Icon name="check" size={15} />{notice}</div>}
        {!visibleAlerts.length ? (
          <div className="empty-state"><Icon name="alert" size={20} /><strong>No alerts in this view</strong><span>{alerts.length ? "Change the status filter to view other alerts." : "Analyzer-created alerts will appear here."}</span></div>
        ) : (
          <div className="table-scroll">
            <table className="data-table alert-data-table">
              <thead>
                <tr>
                  <th><button type="button" onClick={() => toggleSort("threat_type")}>Alert / target <SortMark field="threat_type" active={sortField} direction={sortDirection} /></button></th>
                  <th>Source IP</th>
                  <th><button type="button" onClick={() => toggleSort("severity")}>Severity <SortMark field="severity" active={sortField} direction={sortDirection} /></button></th>
                  <th><button type="button" onClick={() => toggleSort("risk_score")}>Risk <SortMark field="risk_score" active={sortField} direction={sortDirection} /></button></th>
                  <th><button type="button" onClick={() => toggleSort("status")}>Status <SortMark field="status" active={sortField} direction={sortDirection} /></button></th>
                  <th><button type="button" onClick={() => toggleSort("created_at")}>Created <SortMark field="created_at" active={sortField} direction={sortDirection} /></button></th>
                  <th>Proof</th>
                </tr>
              </thead>
              <tbody>
                {visibleAlerts.map((alert) => (
                  <tr key={alert.alert_id} className={selectedAlertId === alert.alert_id ? "selected-row" : ""}>
                    <td><button className="table-primary-link" type="button" onClick={() => openDrawer(alert.alert_id)}><strong>{alert.threat_type}</strong><small>{alert.target}</small><small className="mono">{alert.alert_id}</small></button></td>
                    <td className="mono">{alert.source_ip ?? "—"}</td>
                    <td><span className={`severity-pill ${String(alert.severity ?? "unknown").toLowerCase()}`}>{alert.severity ?? "unknown"}</span></td>
                    <td className="mono">{alert.risk_score ?? "—"}</td>
                    <td><StatusBadge status={alert.status} /></td>
                    <td className="mono">{alert.created_at ? new Date(alert.created_at).toLocaleString() : "—"}</td>
                    <td>{alert.resolution?.evidenceRef ? <span className="evidence-tag">{alert.resolution.evidenceRef}</span> : "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {events.length > 0 && <p className="panel-footnote">Historical threat-feed events: {events.length}. These are read-only and do not enter resolution verification.</p>}
      </section>

      {selectedAlert && (
        <div className="drawer-scrim" onMouseDown={(event) => {
          if (event.target === event.currentTarget) closeDrawer();
        }}>
          <aside className="detail-drawer" role="dialog" aria-modal="true" aria-labelledby="drawer-title">
            <div className="drawer-head">
              <div><span className="section-kicker">ALERT DETAIL</span><h2 id="drawer-title">{selectedAlert.threat_type}</h2><code>{selectedAlert.alert_id}</code></div>
              <button className="icon-button" type="button" onClick={closeDrawer} aria-label="Close alert details">×</button>
            </div>
            {actionError && <div className="inline-error" role="alert">{actionError}</div>}
            <div className="drawer-status"><StatusBadge status={selectedAlert.status} /><span className={`severity-pill ${String(selectedAlert.severity ?? "unknown").toLowerCase()}`}>{selectedAlert.severity ?? "unknown"}</span><span className="mono">{selectedAlert.risk_score ?? "—"} risk</span></div>
            <div className="drawer-metadata">
              <div><span>Source IP</span><code>{selectedAlert.source_ip ?? "—"}</code></div>
              <div><span>Target</span><strong>{selectedAlert.target ?? "—"}</strong></div>
              <div><span>Created</span><code>{selectedAlert.created_at ? new Date(selectedAlert.created_at).toLocaleString() : "—"}</code></div>
              <div><span>Updated</span><code>{selectedAlert.updated_at ? new Date(selectedAlert.updated_at).toLocaleString() : "—"}</code></div>
              <div><span>STIX indicator</span><code>{selectedAlert.stix_indicator_id ?? "Not linked"}</code></div>
            </div>
            <section className="drawer-section">
              <h3>Analyst context / payload</h3>
              <pre className="drawer-payload">{JSON.stringify(selectedAlert.payload ?? {}, null, 2)}</pre>
            </section>
            {selectedAlert.resolution && (
              <section className="drawer-section proof-section">
                <h3>Proof of resolution</h3>
                <div className="proof-item"><span>Action type</span><strong>{selectedAlert.resolution.actionType ?? "—"}</strong></div>
                <div className="proof-item"><span>Remediation</span><p>{selectedAlert.resolution.remediationSteps ?? "—"}</p></div>
                <div className="proof-item"><span>Evidence reference</span><code>{selectedAlert.resolution.evidenceRef ?? "—"}</code></div>
                <div className="proof-item"><span>Firewall rule</span><code className="firewall-rule">{selectedAlert.resolution.firewallRule ?? "Not generated"}</code></div>
                <div className="proof-item"><span>Submitted by</span><strong>{selectedAlert.resolution.submittedBy ?? "—"}</strong></div>
                <div className="proof-item"><span>Submitted at</span><code>{selectedAlert.resolution.submittedAt ? new Date(selectedAlert.resolution.submittedAt).toLocaleString() : "—"}</code></div>
                <div className="proof-item"><span>Verified by / at</span><code>{selectedAlert.resolution.verifiedBy ?? "—"} · {selectedAlert.resolution.verifiedAt ? new Date(selectedAlert.resolution.verifiedAt).toLocaleString() : "—"}</code></div>
                {selectedAlert.resolution.verificationNote && <div className="proof-note">{selectedAlert.resolution.verificationNote}</div>}
              </section>
            )}
            {selectedAlert.sharedProof && (
              <section className="drawer-section proof-section">
                <h3>Shared proof</h3>
                <div className="proof-item"><span>SHA-256 evidence hash</span><code className="mono">{selectedAlert.sharedProof.evidenceHash}</code></div>
                <div className="proof-item"><span>TLP 2.0 level</span><TlpBadge level={selectedAlert.sharedProof.tlpLevel} /></div>
                <div className="proof-item"><span>Origin</span><strong>{selectedAlert.sharedProof.originLabel}</strong></div>
                <div className="proof-item"><span>Privacy Gate</span><strong>{selectedAlert.sharedProof.privacyRedactions?.passed ? "Passed" : "Not checked"}</strong></div>
              </section>
            )}
            {role === "admin" && selectedAlert.privateVault && (
              <section className="drawer-section proof-section">
                <h3>Private operator vault</h3>
                <div className="proof-item"><span>Raw evidence reference</span><code>{selectedAlert.privateVault.rawEvidenceRef ?? "—"}</code></div>
                <div className="proof-item"><span>Raw target</span><code>{selectedAlert.privateVault.rawTarget ?? "—"}</code></div>
                <div className="proof-item"><span>Raw remediation</span><p>{selectedAlert.privateVault.rawRemediationSteps ?? "—"}</p></div>
                <div className="proof-item"><span>Submitted by operator</span><strong>{selectedAlert.privateVault.submittedByOperator ?? "—"}</strong></div>
                <div className="proof-item"><span>Submitted by</span><strong>{selectedAlert.privateVault.submittedBy ?? "—"}</strong></div>
              </section>
            )}
            <div className="drawer-actions">
              {selectedAlert.status === "pending_verification" ? (
                role === "admin" ? (
                  <>
                    <label className="drawer-note-label">Verification note (optional)<textarea value={verificationNote} onChange={(event) => setVerificationNote(event.target.value)} rows={2} maxLength={1000} placeholder="Record the review decision..." /></label>
                    <button className="button button-primary" type="button" onClick={() => verifyResolution(selectedAlert, "approve")} disabled={Boolean(pending)}>{pending === `${selectedAlert.alert_id}:approve` ? "Verifying..." : "Verify & Close"}</button>
                    <button className="button button-danger" type="button" onClick={() => verifyResolution(selectedAlert, "reject")} disabled={Boolean(pending)}>{pending === `${selectedAlert.alert_id}:reject` ? "Rejecting..." : "Reject"}</button>
                  </>
                ) : <div className="drawer-hint">Awaiting an administrator to verify submitted proof.</div>
              ) : ["resolved", "false_positive"].includes(selectedAlert.status) ? (
                <div className="drawer-hint">This alert is closed. Lifecycle evidence is recorded in the audit trail.</div>
              ) : resolutionAlertId === selectedAlert.alert_id ? (
                <form className="resolution-form" onSubmit={(event) => submitResolution(event, selectedAlert)}>
                  <h3>Submit resolution proof</h3>
                  <label>Action type<select value={resolutionDraft.actionType} onChange={(event) => setResolutionDraft((current) => ({ ...current, actionType: event.target.value }))} required>
                    {["IP Blocklisted", "Rate Limit Applied", "DNS Sinkholed", "Patched", "Other"].map((action) => <option key={action} value={action}>{action}</option>)}
                  </select></label>
                  <label>Remediation steps<textarea value={resolutionDraft.remediationSteps} onChange={(event) => setResolutionDraft((current) => ({ ...current, remediationSteps: event.target.value }))} required maxLength={5000} rows={4} /><PrivacyPreview value={resolutionDraft.remediationSteps} /></label>
                  <label>Evidence / Rule reference<input value={resolutionDraft.evidenceRef} onChange={(event) => setResolutionDraft((current) => ({ ...current, evidenceRef: event.target.value }))} placeholder="FW-RULE-402" required maxLength={500} /><PrivacyPreview value={resolutionDraft.evidenceRef} /></label>
                  <label>TLP 2.0 Level<select value={resolutionDraft.tlpLevel} onChange={(event) => setResolutionDraft((current) => ({ ...current, tlpLevel: event.target.value }))}>
                    {["TLP:CLEAR", "TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED"].map((level) => <option key={level} value={level}>{level}</option>)}
                  </select></label>
                  <label className="checkbox-label"><input type="checkbox" checked={resolutionDraft.shareAnonymized} onChange={(event) => setResolutionDraft((current) => ({ ...current, shareAnonymized: event.target.checked }))} />Anonymize originating operator</label>
                  <div className="drawer-action-row">
                    <button className="button button-primary" type="submit" disabled={Boolean(pending)}>{pending === `${selectedAlert.alert_id}:resolved` ? "Submitting..." : "Submit proof"}</button>
                    <button className="button button-secondary" type="button" onClick={() => setResolutionAlertId("")} disabled={Boolean(pending)}>Cancel</button>
                  </div>
                </form>
              ) : (
                <>
                  <button className="button button-secondary" type="button" onClick={() => changeStatus(selectedAlert.alert_id, "acknowledged")} disabled={Boolean(pending)}>Acknowledge</button>
                  <button className="button button-danger" type="button" onClick={() => changeStatus(selectedAlert.alert_id, "false_positive")} disabled={Boolean(pending)}>False Positive</button>
                  <button className="button button-primary" type="button" onClick={() => openResolutionForm(selectedAlert)}>Resolve</button>
                </>
              )}
            </div>
          </aside>
        </div>
      )}
    </>
  );
}

function SortMark({ field, active, direction }) {
  return <span className={`sort-mark ${active === field ? "active" : ""}`}>{active === field ? direction === "asc" ? "↑" : "↓" : "↕"}</span>;
}

function StatusBadge({ status }) {
  const normalized = String(status ?? "new").toLowerCase().replaceAll(" ", "_");
  const label = normalized === "new" ? "open" : normalized.replaceAll("_", " ");
  return <span className={`status-badge status-${normalized}`}>{label}</span>;
}

function TlpBadge({ level = "TLP:GREEN" }) {
  const colors = {
    "TLP:CLEAR": ["#e9ecef", "#343a40"],
    "TLP:GREEN": ["#d9f3e5", "#17633b"],
    "TLP:AMBER": ["#fff0c2", "#805700"],
    "TLP:AMBER+STRICT": ["#ffe1bf", "#8a3f00"],
    "TLP:RED": ["#ffdddd", "#8f2020"],
  };
  const [background, foreground] = colors[level] ?? colors["TLP:GREEN"];
  return <span className={`tlp-badge ${level.toLowerCase().replaceAll(":", "-").replaceAll("+", "-")}`} style={{
    display: "inline-flex",
    alignItems: "center",
    padding: "3px 8px",
    borderRadius: 999,
    backgroundColor: background,
    color: foreground,
    fontSize: 11,
    fontWeight: 700,
    whiteSpace: "nowrap",
  }}>{level}</span>;
}

function StixFeed({
  objects,
  alerts,
  error,
  api,
  onRefresh,
  refreshing,
  onRefreshAudits,
}) {
  const [copiedId, setCopiedId] = useState("");
  const [copyError, setCopyError] = useState("");
  const [feedPull, setFeedPull] = useState(null);
  const [feedPullError, setFeedPullError] = useState("");
  const [feedDateAddedLast, setFeedDateAddedLast] = useState("");
  const [filter, setFilter] = useState("all");
  const [search, setSearch] = useState("");
  const [selectedObjectId, setSelectedObjectId] = useState("");
  const [signatureStates, setSignatureStates] = useState({});
  const indicators = objects.filter((object) => object.type === "indicator");
  const relationships = objects.filter((object) => object.type === "relationship");
  const normalizedSearch = search.trim().toLowerCase();
  const filteredObjects = objects.filter((object) => {
    if (filter === "indicator" && object.type !== "indicator") return false;
    if (filter === "course-of-action" && object.type !== "course-of-action") return false;
    return !normalizedSearch || `${object.name ?? ""} ${object.id ?? ""} ${object.description ?? ""}`.toLowerCase().includes(normalizedSearch);
  });
  const alertByIndicator = useMemo(
    () => new Map(alerts.map((alert) => [alert.stix_indicator_id, alert])),
    [alerts],
  );
  const selectedObject = objects.find((object) => object.id === selectedObjectId);
  const discoveryUrl = `${API_BASE}/taxii2/`;
  const apiRootUrl = `${API_BASE}/taxii2/fti/`;
  const collectionUrl = `${API_BASE}/taxii2/fti/collections/mitigations/objects/`;
  const curlCommand = `curl "${collectionUrl}?match[type]=course-of-action,relationship&limit=20" -H "Accept: application/taxii+json;version=2.1" -H "x-operator-key: $OPERATOR_API_KEY"`;

  async function copyFeedText(value, key) {
    setCopyError("");
    try {
      await navigator.clipboard.writeText(value);
      setCopiedId(key);
      window.setTimeout(() => setCopiedId(""), 1800);
    } catch {
      setCopyError("Clipboard access is unavailable in this browser.");
    }
  }

  async function testFeedPull() {
    setFeedPullError("");
    setFeedPull(null);
    setFeedDateAddedLast("");
    try {
      const envelope = await api("/taxii2/fti/collections/mitigations/objects/?limit=20", {
        headers: { Accept: "application/taxii+json;version=2.1" },
        onHeaders: (headers) => setFeedDateAddedLast(headers.get("X-TAXII-Date-Added-Last") ?? ""),
      });
      setFeedPull(envelope);
    } catch (requestError) {
      setFeedPullError(requestError.message || "The TAXII feed pull failed.");
    } finally {
      await onRefreshAudits?.();
    }
  }

  async function copyObject(object) {
    setCopyError("");
    try {
      await navigator.clipboard.writeText(JSON.stringify(object, null, 2));
      setCopiedId(object.id);
      window.setTimeout(() => setCopiedId(""), 1800);
    } catch {
      setCopyError("Clipboard access is unavailable in this browser.");
    }
  }

  async function copyFirewallRule(object) {
    const rule = firewallRuleFrom(object.description);
    if (!rule) {
      setCopyError("No firewall rule is published for this mitigation.");
      return;
    }
    setCopyError("");
    try {
      await navigator.clipboard.writeText(rule);
      setCopiedId(`${object.id}:firewall`);
      window.setTimeout(() => setCopiedId(""), 1800);
    } catch {
      setCopyError("Clipboard access is unavailable in this browser.");
    }
  }

  async function exportBundle() {
    setCopyError("");
    try {
      const bundle = await api("/api/stix/bundle");
      downloadJson(bundle, "federated-telecom-stix-bundle.json");
    } catch (requestError) {
      setCopyError(requestError.message || "The STIX bundle could not be exported.");
    }
  }

  async function verifyPlaybook(object) {
    setSignatureStates((current) => ({ ...current, [object.id]: "checking" }));
    try {
      const result = await api("/api/stix/verify-playbook", {
        method: "POST",
        body: JSON.stringify({ courseOfAction: object }),
      });
      setSignatureStates((current) => ({
        ...current,
        [object.id]: result.valid ? "valid" : "tampered",
      }));
    } catch (requestError) {
      setSignatureStates((current) => ({ ...current, [object.id]: "error" }));
      setCopyError(requestError.message || "Playbook signature verification failed.");
    }
  }

  async function copyPlaybookSection(object, suffix, value) {
    setCopyError("");
    try {
      await navigator.clipboard.writeText(JSON.stringify(value, null, 2));
      setCopiedId(`${object.id}:${suffix}`);
      window.setTimeout(() => setCopiedId(""), 1800);
    } catch {
      setCopyError("Clipboard access is unavailable in this browser.");
    }
  }

  return (
    <section className="panel stix-panel" id="indicators">
      <div className="panel-heading">
        <div className="panel-title-wrap">
          <span className="panel-icon panel-icon-blue"><Icon name="shield" /></span>
          <div><span className="section-kicker">THREAT INTELLIGENCE</span><h2>STIX 2.1 intelligence feed</h2></div>
        </div>
        <button className="button button-secondary export-button" onClick={exportBundle} disabled={!objects.length} type="button">
          <Icon name="download" size={15} />Export bundle
        </button>
      </div>
      <p className="panel-description">Structured indicators and verified mitigation playbooks ready for downstream threat-intelligence exchange.</p>
      <p className="panel-footnote">TLP:RED and TLP:AMBER+STRICT objects are excluded automatically from peer exports.</p>
      <section className="panel feed-access-card" aria-label="TAXII 2.1 operator pull access">
        <PanelHeading kicker="MACHINE-TO-MACHINE" title="Operator Feed / TAXII 2.1 Pull Access" />
        <div className="feed-access-links">
          <div className="feed-access-row">
            <strong>Discovery</strong><code>{discoveryUrl}</code>
            <button className="copy-button" type="button" onClick={() => copyFeedText(discoveryUrl, "taxii-discovery")}>{copiedId === "taxii-discovery" ? "Copied" : "Copy URL"}</button>
          </div>
          <div className="feed-access-row">
            <strong>API Root</strong><code>{apiRootUrl}</code>
            <button className="copy-button" type="button" onClick={() => copyFeedText(apiRootUrl, "taxii-root")}>{copiedId === "taxii-root" ? "Copied" : "Copy URL"}</button>
          </div>
        </div>
        <div className="feed-collection-chips" aria-label="Read-only TAXII collections">
          {["mitigations", "indicators", "all"].map((collection) => {
            const url = `${API_BASE}/taxii2/fti/collections/${collection}/objects/`;
            return (
              <button className="copy-button" type="button" key={collection} onClick={() => copyFeedText(url, `taxii-${collection}`)}>
                {collection} · {copiedId === `taxii-${collection}` ? "Copied" : "Copy"}
                <small>application/taxii+json;version=2.1</small>
              </button>
            );
          })}
        </div>
        <p className="panel-footnote">TLP:CLEAR and TLP:GREEN are shared with peer operators. TLP:AMBER, TLP:AMBER+STRICT, and TLP:RED are withheld cross-operator. <code>privateVault</code> is always stripped.</p>
        <div className="feed-curl-command">
          <span className="section-kicker">READY-TO-COPY PULL</span>
          <pre className="json-preview">{curlCommand}</pre>
          <button className="copy-button" type="button" onClick={() => copyFeedText(curlCommand, "taxii-curl")}>
            {copiedId === "taxii-curl" ? "Command copied" : "Copy curl command"}
          </button>
        </div>
        <div className="feed-pull-test">
          <button className="button button-secondary" type="button" onClick={testFeedPull}>Test Feed Pull</button>
          {feedPull && (
            <div role="status">
              <span>{feedPull.objects?.length ?? 0} object(s) returned</span>
              <span>More: {feedPull.more ? "Yes" : "No"}</span>
              {feedDateAddedLast && <span>X-TAXII-Date-Added-Last: <code>{feedDateAddedLast}</code></span>}
              <details className="playbook-details">
                <summary>Envelope preview</summary>
                <pre className="json-preview">{JSON.stringify(feedPull, null, 2)}</pre>
              </details>
            </div>
          )}
          {feedPullError && <div className="inline-error" role="alert">{feedPullError}</div>}
        </div>
      </section>
      {error && <div className="panel-warning"><Icon name="alert" size={15} />Indicator feed: {error}</div>}
      {copyError && <div className="inline-error" role="alert">{copyError}</div>}
      <div className="stix-feed-meta">
        <span><span className="tiny-dot" /> STIX 2.1 BUNDLE</span><button className="subtle-action" onClick={onRefresh} disabled={refreshing}><Icon name="refresh" size={14} />Refresh</button>
      </div>
      <RelationshipGraph objects={objects} onSelect={(object) => setSelectedObjectId(object.id)} />
      {selectedObject && (
        <div className="graph-inspector">
          <span className="section-kicker">SELECTED OBJECT</span>
          <strong>{selectedObject.name ?? selectedObject.relationship_type ?? selectedObject.type}</strong>
          <code>{selectedObject.id}</code>
          <button className="text-action" type="button" onClick={() => copyObject(selectedObject)}>Copy selected JSON</button>
        </div>
      )}
      <div className="feed-controls">
        <label className="filter-control">Object type
          <select value={filter} onChange={(event) => setFilter(event.target.value)}>
            <option value="all">All STIX objects</option>
            <option value="indicator">Indicators</option>
            <option value="course-of-action">Verified mitigations</option>
          </select>
        </label>
        <label className="feed-search">Search feed
          <input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Name, ID, or content" />
        </label>
      </div>
      {!objects.length ? (
        <div className="empty-state stix-empty"><Icon name="shield" size={20} /><strong>No STIX objects in feed</strong><span>Indicators and verified mitigation playbooks will appear here.</span></div>
      ) : !filteredObjects.length ? (
        <div className="empty-state stix-empty"><strong>No matching objects</strong><span>Adjust the object type or search query.</span></div>
      ) : (
        <div className="stix-object-list">
          {filteredObjects.map((object) => object.type === "indicator" ? (() => {
            const indicator = object;
            const alert = alertByIndicator.get(indicator.id);
            const expiry = indicator.valid_until ? new Date(indicator.valid_until) : null;
            const expired = expiry && !Number.isNaN(expiry.getTime()) && expiry.getTime() < Date.now();
            return (
              <article className="stix-object-card" key={indicator.id} onClick={() => setSelectedObjectId(indicator.id)}>
                <div className="indicator-card-top">
                  <div><span className="indicator-type">{(indicator.labels?.[0] ?? "indicator").replaceAll("_", " ")}</span><span className="indicator-id">{indicator.id}</span></div>
                  <button className="copy-button" onClick={(event) => { event.stopPropagation(); copyObject(indicator); }} type="button">
                    <Icon name={copiedId === indicator.id ? "check" : "copy"} size={14} />
                    {copiedId === indicator.id ? "Copied" : "Copy JSON"}
                  </button>
                </div>
                <p className="indicator-name">{indicator.name ?? "Threat indicator"}</p>
                <div className="pattern-box"><span>PATTERN</span><code>{indicator.pattern ?? "Pattern unavailable"}</code></div>
                <div className="indicator-properties">
                  <div><span>Severity</span>{alert ? <span className={`severity-pill ${alert.severity}`}>{alert.severity}</span> : <strong className="not-rated">Not provided</strong>}</div>
                  <div><span>Confidence</span><strong>{Number.isFinite(Number(indicator.confidence)) ? `${indicator.confidence}%` : "—"}</strong></div>
                  <div><span>Valid until</span><strong className={expired ? "expired" : ""}>{expiry && !Number.isNaN(expiry.getTime()) ? expiry.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" }) : "No expiry set"}</strong></div>
                </div>
              </article>
            );
          })() : object.type === "course-of-action" ? (
            <article className="stix-object-card mitigation-card" key={object.id} onClick={() => setSelectedObjectId(object.id)}>
              {(() => {
                const verification = object.x_fti_verification ?? {};
                const playbook = object.x_fti_playbook ?? {};
                const workflowSteps = Object.entries(playbook.workflow ?? {})
                  .filter(([, step]) => step?.type === "action");
                const openc2 = object.x_fti_openc2;
                const signatureState = signatureStates[object.id];
                return (
                  <>
              <div className="indicator-card-top">
                <div><span className="indicator-type">VERIFIED MITIGATION</span><span className="indicator-id">{object.id}</span></div>
                <div className="card-actions">
                  <button className="copy-button" onClick={(event) => { event.stopPropagation(); copyFirewallRule(object); }} type="button">
                    <Icon name={copiedId === `${object.id}:firewall` ? "check" : "copy"} size={14} />
                    {copiedId === `${object.id}:firewall` ? "Rule copied" : "Copy firewall rule"}
                  </button>
                  <button className="copy-button" onClick={(event) => { event.stopPropagation(); copyObject(object); }} type="button">
                    <Icon name={copiedId === object.id ? "check" : "copy"} size={14} />
                    {copiedId === object.id ? "Copied" : "Copy JSON"}
                  </button>
                </div>
              </div>
              <p className="indicator-name">{object.name}</p>
              <div className="mitigation-proof-badges">
                <TlpBadge level={verification.tlpLevel ?? object.labels?.[0]} />
                <span>Origin: <strong>{verification.originLabel ?? "—"}</strong></span>
                <span className="mono" title={verification.evidenceHash}>SHA-256 {verification.evidenceHash ? `${verification.evidenceHash.slice(0, 12)}…` : "—"}</span>
              </div>
              <div className="playbook-copy">{object.description}</div>
              <div className="indicator-properties">
                <div><span>Signature</span><strong>{verification.signatureAlgorithm ?? "—"}</strong></div>
                <div><span>Signed at</span><strong>{verification.signedAt ? new Date(verification.signedAt).toLocaleString() : "—"}</strong></div>
                <div><span>Linked indicator</span><strong>{relationships.find((relationship) => relationship.source_ref === object.id)?.target_ref ?? "—"}</strong></div>
              </div>
              <details className="playbook-details" onClick={(event) => event.stopPropagation()}>
                <summary>CACAO v2.0 Workflow Steps</summary>
                <ol>{workflowSteps.map(([key, step]) => <li key={key}><strong>{step.name}</strong> — {step.description}</li>)}</ol>
                <button className="copy-button" type="button" onClick={() => copyPlaybookSection(object, "playbook", playbook)}>
                  <Icon name={copiedId === `${object.id}:playbook` ? "check" : "copy"} size={14} />
                  {copiedId === `${object.id}:playbook` ? "Copied" : "Copy workflow JSON"}
                </button>
              </details>
              {openc2 && (
                <details className="playbook-details" onClick={(event) => event.stopPropagation()}>
                  <summary>OpenC2 v1.0 JSON</summary>
                  <pre className="json-preview">{JSON.stringify(openc2, null, 2)}</pre>
                  <button className="copy-button" type="button" onClick={() => copyPlaybookSection(object, "openc2", openc2)}>
                    <Icon name={copiedId === `${object.id}:openc2` ? "check" : "copy"} size={14} />
                    {copiedId === `${object.id}:openc2` ? "Copied" : "Copy OpenC2 JSON"}
                  </button>
                </details>
              )}
              <div className="signature-verification">
                <button className="button button-secondary" type="button" onClick={(event) => { event.stopPropagation(); verifyPlaybook(object); }} disabled={signatureState === "checking"}>
                  {signatureState === "checking" ? "Verifying..." : "Verify Signature"}
                </button>
                {signatureState === "valid" && <strong role="status">Signature Valid</strong>}
                {signatureState === "tampered" && <strong role="status">Tampered</strong>}
                {signatureState === "error" && <strong role="status">Verification unavailable</strong>}
              </div>
                  </>
                );
              })()}
            </article>
          ) : null)}
        </div>
      )}
      <div className="stix-footnote"><Icon name="lock" size={13} /> Indicators are signed on analysis; verified mitigations include resolution proof.</div>
    </section>
  );
}

function RelationshipGraph({ objects, onSelect }) {
  const actions = objects.filter((object) => object.type === "course-of-action");
  const indicators = objects.filter((object) => object.type === "indicator");
  const relationships = objects.filter((object) => object.type === "relationship");
  const nodes = relationships.map((relationship) => ({
    relationship,
    action: actions.find((object) => object.id === relationship.source_ref),
    indicator: indicators.find((object) => object.id === relationship.target_ref),
  })).filter((entry) => entry.action && entry.indicator);

  if (!nodes.length) {
    return (
      <div className="relationship-wrap">
        <div className="graph-title"><span className="section-kicker">STIX 2.1 RELATIONSHIP GRAPH</span></div>
        <div className="graph-empty">Verified mitigation relationships will appear when a course of action mitigates an indicator.</div>
      </div>
    );
  }

  const rowHeight = 84;
  return (
    <div className="relationship-wrap">
      <div className="graph-title"><span className="section-kicker">STIX 2.1 RELATIONSHIP GRAPH</span><span>{nodes.length} mitigates link{nodes.length === 1 ? "" : "s"}</span></div>
      <svg className="relationship-svg" viewBox={`0 0 780 ${nodes.length * rowHeight + 12}`} role="img" aria-label="Course of action mitigates indicator relationship graph">
        <defs><marker id="mitigates-arrow" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto"><path d="M0 0L7 3L0 6" className="graph-arrowhead" /></marker></defs>
        {nodes.map(({ relationship, action, indicator }, index) => {
          const y = index * rowHeight + 38;
          return (
            <g key={relationship.id}>
              <line x1="290" y1={y} x2="474" y2={y} className="graph-edge" markerEnd="url(#mitigates-arrow)" />
              <text x="382" y={y - 9} textAnchor="middle" className="graph-edge-label">mitigates</text>
              <g className="relationship-node action-node" role="button" tabIndex="0" onClick={() => onSelect(action)} onKeyDown={(event) => { if (event.key === "Enter") onSelect(action); }}>
                <rect x="14" y={y - 25} width="276" height="50" rx="8" />
                <text x="27" y={y - 3} className="graph-node-type">COURSE OF ACTION</text>
                <text x="27" y={y + 13} className="graph-node-label">{action.name}</text>
              </g>
              <g className="relationship-node indicator-node" role="button" tabIndex="0" onClick={() => onSelect(indicator)} onKeyDown={(event) => { if (event.key === "Enter") onSelect(indicator); }}>
                <rect x="476" y={y - 25} width="288" height="50" rx="8" />
                <text x="489" y={y - 3} className="graph-node-type">INDICATOR</text>
                <text x="489" y={y + 13} className="graph-node-label">{indicator.id}</text>
              </g>
            </g>
          );
        })}
      </svg>
      <p className="graph-caption">Select a node to inspect the published STIX object.</p>
    </div>
  );
}

function firewallRuleFrom(description = "") {
  return description.match(/^Firewall rule:\s*(.+)$/m)?.[1]?.trim() || "";
}

function createUuid() {
  if (globalThis.crypto?.randomUUID) return globalThis.crypto.randomUUID();
  return "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, (character) => {
    const value = Math.random() * 16 | 0;
    return (character === "x" ? value : value & 0x3 | 0x8).toString(16);
  });
}

function downloadJson(value, filename) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(value, null, 2)], { type: "application/json" }));
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  anchor.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export default AuthGate;
