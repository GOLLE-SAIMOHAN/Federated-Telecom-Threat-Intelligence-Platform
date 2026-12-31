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
  refresh: "M20 7v5h-5M4 17v-5h5m11-1a8 8 0 0 0-14.5-4L4 7m0 5a8 8 0 0 0 14.5 4L20 17",
  shield: "M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11Z",
  signal: "M2 12h4l3-9 6 18 3-9h4",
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

async function fetchJson(path, { token, onUnauthorized, ...options } = {}) {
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

function AuthGate() {
  const [session, setSession] = useState(null);
  const logout = useCallback(() => setSession(null), []);

  if (!session) {
    return <LoginScreen onLogin={setSession} />;
  }
  return <Dashboard token={session.token} role={session.role} onLogout={logout} />;
}

function LoginScreen({ onLogin }) {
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
    <main className="login-shell">
      <div className="login-glow login-glow-one" />
      <div className="login-glow login-glow-two" />
      <section className="login-card">
        <div className="login-brand">
          <span className="brand-mark"><Icon name="signal" size={23} /></span>
          <span className="brand-caption">FEDERATED TELECOM / SOC</span>
        </div>
        <p className="eyebrow">Zero-trust access</p>
        <h1>Sign in to the<br /><span>threat intelligence platform</span></h1>
        <p className="login-intro">Review federated signals, triage alerts, and inspect STIX indicators across your operator network.</p>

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
            {busy ? "Authenticating" : "Sign in to SOC"}
            {!busy && <Icon name="arrow" size={17} />}
          </button>
        </form>
        <div className="login-footnote">
          <span className="secure-dot" />
          <span>Protected with short-lived bearer sessions</span>
        </div>
      </section>
      <div className="login-aside">
        <div className="orbit orbit-large" /><div className="orbit orbit-small" />
        <div className="login-aside-copy">
          <span className="eyebrow">Collaborative defense</span>
          <h2>One signal.<br />Four operators.<br /><span>A stronger network.</span></h2>
          <p>Federated learning turns distributed telecom telemetry into shared threat intelligence without centralizing raw records.</p>
        </div>
        <div className="aside-stats">
          <div><strong>04</strong><span>operator clients</span></div>
          <div><strong>5G</strong><span>network focus</span></div>
          <div><strong>STIX</strong><span>open intelligence</span></div>
        </div>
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

function Dashboard({ token, role, onLogout }) {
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

  const api = useCallback(async (path, options = {}) => fetchJson(path, {
    ...options,
    token,
    onUnauthorized: onLogout,
  }), [token, onLogout]);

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

  return (
    <div className="dashboard-shell">
      <aside className="sidebar">
        <a className="sidebar-brand" href="#overview" aria-label="Federated Telecom SOC home">
          <span className="brand-mark"><Icon name="signal" size={22} /></span>
          <span><strong>FTI</strong><small>THREAT INTEL</small></span>
        </a>
        <div className="sidebar-label">WORKSPACE</div>
        <nav className="side-nav" aria-label="Dashboard sections">
          <a className="side-link active" href="#overview"><span className="nav-icon"><Icon name="globe" /></span>Overview</a>
          <a className="side-link" href="#analyzer"><span className="nav-icon"><Icon name="signal" /></span>Threat analyzer</a>
          <a className="side-link" href="#alerts"><span className="nav-icon"><Icon name="alert" /></span>Alert triage<span className="nav-count">{alerts.length}</span></a>
          <a className="side-link" href="#indicators"><span className="nav-icon"><Icon name="shield" /></span>STIX indicators</a>
        </nav>
        <div className="sidebar-spacer" />
        <div className="sidebar-network">
          <div className={`network-mark ${health.state}`}><Icon name="signal" size={18} /></div>
          <div><strong>Federated network</strong><span>{operators.length || "—"} operator clients</span></div>
          <span className={`tiny-dot ${health.state}`} />
        </div>
        <div className="sidebar-version">SOC CONSOLE <span>v1.0</span></div>
      </aside>

      <main className="main-content">
        <header className="top-header">
          <div className="mobile-brand"><span className="brand-mark"><Icon name="signal" size={18} /></span><strong>FTI SOC</strong></div>
          <div className={`health-status ${health.state}`} title={health.checkedAt ? `Last checked ${health.checkedAt.toLocaleTimeString()}` : health.message}>
            <span className="health-light" />
            <span className="health-label">{health.state === "online" ? "Backend online" : health.state === "checking" ? "Checking backend" : "Backend reconnecting"}</span>
            <span className="health-detail">{health.message}</span>
          </div>
          <div className="user-tools">
            <span className="environment-pill"><span /> LIVE API</span>
            <span className="role-badge">{String(role).toUpperCase()}</span>
            <button className="icon-button logout-button" onClick={onLogout} title="Log out" aria-label="Log out">
              <Icon name="logout" size={17} /><span>Logout</span>
            </button>
          </div>
        </header>

        <div className="page-wrap">
          <section className="page-heading" id="overview">
            <div>
              <div className="eyebrow"><span className="live-pulse" /> SECURITY OPERATIONS CENTER</div>
              <h1>Federated Telecom Threat<br className="desktop-break" /> Intelligence Platform</h1>
              <p>Cross-operator threat visibility, backed by federated signals and actionable intelligence.</p>
            </div>
            <button className="button button-secondary refresh-button" onClick={loadDashboard} disabled={refreshing}>
              <Icon name="refresh" size={16} />{refreshing ? "Refreshing" : "Refresh data"}
            </button>
          </section>

          <section className="kpi-grid" aria-label="Platform overview">
            <KpiCard
              icon="globe"
              label="Active operators"
              value={loading && !operators.length ? "—" : String(operators.length).padStart(2, "0")}
              detail={operators.length ? operators.map(operatorCode).join("  ·  ") : "Waiting for operator data"}
              tone="mint"
            />
            <KpiCard
              icon="alert"
              label="Total alerts"
              value={loading ? "—" : totalAlerts.toLocaleString()}
              detail={`${historicalEvents.length} threat events in current feed`}
              tone="amber"
            />
            <KpiCard
              icon="shield"
              label="Active STIX indicators"
              value={loading && !indicators.length ? "—" : indicators.length.toLocaleString()}
              detail="STIX 2.1 intelligence objects"
              tone="blue"
            />
            <KpiCard
              icon="signal"
              label="Global model round"
              value={roundCount ? `R${roundCount}` : "—"}
              detail={snapshot.experiments?.federated?.iid ? "Federated model report available" : "Awaiting model report"}
              tone="violet"
            />
          </section>

          <div className="section-heading">
            <div><span className="section-kicker">LIVE OPERATIONS</span><h2>Threat response workspace</h2></div>
            <span className={`sync-label ${health.state}`}><span className="tiny-dot" />{health.state === "online" ? "Connected to backend" : health.message}</span>
          </div>

          <div className="workspace-grid">
            <ThreatAnalyzer api={api} onResult={addAnalysisResult} />
            <StixFeed
              objects={stixObjects}
              alerts={alerts}
              error={panelErrors.stix}
              onRefresh={loadDashboard}
              refreshing={refreshing}
            />
          </div>

          <AlertTriage
            alerts={alerts}
            events={historicalEvents}
            total={totalAlerts}
            alertError={panelErrors.alerts}
            threatError={panelErrors.threats}
            role={role}
            onTriage={triageAlert}
            onVerify={verifyAlert}
          />

          <footer className="page-footer">
            <span><span className="footer-mark" /> FEDERATED TELECOM THREAT INTELLIGENCE</span>
            <span>Intelligence stays actionable. Raw operator data stays local.</span>
          </footer>
        </div>
      </main>
    </div>
  );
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

function ThreatAnalyzer({ api, onResult }) {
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

  return (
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
          </label>
          <label>Threat type
            <select name="threat_type" value={form.threat_type} onChange={updateField}>
              {threatTypes.map((type) => <option value={type} key={type}>{type.replaceAll("_", " ")}</option>)}
            </select>
          </label>
        </div>
        <label>Target
          <input name="target" value={form.target} onChange={updateField} required maxLength={2048} placeholder="e.g. signaling gateway" />
        </label>
        <label>Payload / analyst context
          <textarea name="payload" value={form.payload} onChange={updateField} rows="3" placeholder="Describe the observed activity..." />
        </label>
        {error && <div className="inline-error" role="alert"><Icon name="alert" size={16} />{error}</div>}
        <button className="button button-primary analyze-button" type="submit" disabled={busy}>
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
  );
}

function AlertTriage({ alerts, events, total, alertError, threatError, role, onTriage, onVerify }) {
  const [pending, setPending] = useState("");
  const [actionError, setActionError] = useState("");
  const [notice, setNotice] = useState("");
  const [resolutionAlertId, setResolutionAlertId] = useState("");
  const [resolutionDraft, setResolutionDraft] = useState({
    actionType: "Other",
    remediationSteps: "",
    evidenceRef: "",
  });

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
    setResolutionDraft({ actionType, remediationSteps, evidenceRef: "" });
    setResolutionAlertId(alert.alert_id);
    setActionError("");
    setNotice("");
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
      await onVerify(alert.alert_id, decision);
      setNotice(`Alert ${alert.alert_id.slice(0, 8)} ${decision === "approve" ? "verified and closed" : "returned for remediation"}.`);
    } catch (requestError) {
      setActionError(requestError.message || "Unable to verify this resolution.");
    } finally {
      setPending("");
    }
  }

  return (
    <section className="panel triage-panel" id="alerts">
      <div className="panel-heading">
        <div className="panel-title-wrap">
          <span className="panel-icon panel-icon-amber"><Icon name="alert" /></span>
          <div><span className="section-kicker">SOC QUEUE</span><h2>Alert triage</h2></div>
        </div>
        <span className="queue-count">{total.toLocaleString()} <span>signals</span></span>
      </div>
      <p className="panel-description">Triage new analyzer alerts directly. Existing threat-feed events remain read-only because the API does not expose them as triage records.</p>
      {alertError && <div className="panel-warning"><Icon name="alert" size={15} />Alert list: {alertError}</div>}
      {threatError && <div className="panel-warning"><Icon name="alert" size={15} />Threat feed: {threatError}</div>}
      {actionError && <div className="inline-error" role="alert">{actionError}</div>}
      {notice && <div className="inline-success" role="status"><Icon name="check" size={15} />{notice}</div>}
      <div className="table-scroll">
        <table className="alerts-table">
          <thead><tr><th>Signal</th><th>Source</th><th>Severity</th><th>Risk / confidence</th><th>Status</th><th>Response</th></tr></thead>
          <tbody>
            {alerts.map((alert) => (
              <React.Fragment key={alert.alert_id}>
                <tr>
                  <td><strong>{alert.threat_type}</strong><span className="table-secondary">{alert.target}</span></td>
                  <td className="mono">{alert.source_ip}</td>
                  <td><span className={`severity-pill ${alert.severity}`}>{alert.severity}</span></td>
                  <td><div className="score-cell"><span>{alert.risk_score}%</span><span className="score-track"><i style={{ width: `${alert.risk_score}%` }} /></span></div></td>
                  <td><StatusBadge status={alert.status} /></td>
                  <td>
                    <div className="triage-actions">
                      {alert.status === "pending_verification" ? (
                        role === "admin" ? (
                          <>
                            <button className="mini-action resolve" type="button" onClick={() => verifyResolution(alert, "approve")} disabled={Boolean(pending)}>
                              {pending === `${alert.alert_id}:approve` ? <span className="mini-spinner" /> : "Verify & Close"}
                            </button>
                            <button className="mini-action false" type="button" onClick={() => verifyResolution(alert, "reject")} disabled={Boolean(pending)}>
                              {pending === `${alert.alert_id}:reject` ? <span className="mini-spinner" /> : "Reject"}
                            </button>
                          </>
                        ) : <span className="readonly-label">Awaiting admin verification</span>
                      ) : ["resolved", "false_positive"].includes(alert.status) ? (
                        <span className="readonly-label">{alert.status === "resolved" ? "Resolution verified" : "Closed as false positive"}</span>
                      ) : (
                        <>
                          <button
                            className="mini-action ack"
                            type="button"
                            onClick={() => changeStatus(alert.alert_id, "acknowledged")}
                            disabled={Boolean(pending)}
                          >
                            {pending === `${alert.alert_id}:acknowledged` ? <span className="mini-spinner" /> : "Acknowledge"}
                          </button>
                          <button
                            className="mini-action resolve"
                            type="button"
                            onClick={() => openResolutionForm(alert)}
                            disabled={Boolean(pending)}
                          >
                            Resolve
                          </button>
                          <button
                            className="mini-action false"
                            type="button"
                            onClick={() => changeStatus(alert.alert_id, "false_positive")}
                            disabled={Boolean(pending)}
                          >
                            {pending === `${alert.alert_id}:false_positive` ? <span className="mini-spinner" /> : "False positive"}
                          </button>
                        </>
                      )}
                    </div>
                  </td>
                </tr>
                {resolutionAlertId === alert.alert_id && (
                  <tr>
                    <td colSpan={6}>
                      <form className="triage-actions" onSubmit={(event) => submitResolution(event, alert)}>
                        <label>
                          Action type
                          <select
                            value={resolutionDraft.actionType}
                            onChange={(event) => setResolutionDraft((current) => ({ ...current, actionType: event.target.value }))}
                            required
                          >
                            {["IP Blocklisted", "Rate Limit Applied", "DNS Sinkholed", "Patched", "Other"].map((action) => (
                              <option key={action} value={action}>{action}</option>
                            ))}
                          </select>
                        </label>
                        <label>
                          Remediation steps
                          <textarea
                            value={resolutionDraft.remediationSteps}
                            onChange={(event) => setResolutionDraft((current) => ({ ...current, remediationSteps: event.target.value }))}
                            required
                            maxLength={5000}
                            rows={3}
                          />
                        </label>
                        <label>
                          Evidence / Rule reference
                          <input
                            value={resolutionDraft.evidenceRef}
                            onChange={(event) => setResolutionDraft((current) => ({ ...current, evidenceRef: event.target.value }))}
                            placeholder="FW-RULE-402"
                            required
                            maxLength={500}
                          />
                        </label>
                        <button className="mini-action resolve" type="submit" disabled={Boolean(pending)}>
                          {pending === `${alert.alert_id}:resolved` ? <span className="mini-spinner" /> : "Submit proof"}
                        </button>
                        <button className="mini-action ack" type="button" onClick={() => setResolutionAlertId("")} disabled={Boolean(pending)}>Cancel</button>
                      </form>
                    </td>
                  </tr>
                )}
                {alert.resolution && (alert.status === "pending_verification" || alert.resolution.verifiedAt) && (
                  <tr>
                    <td colSpan={6}>
                      <div className="pattern-box">
                        <strong>{alert.status === "pending_verification" ? "Submitted resolution proof" : "Resolution proof"}</strong>
                        <div>Action: {alert.resolution.actionType}</div>
                        <div>Remediation: {alert.resolution.remediationSteps}</div>
                        <div>Evidence / Rule reference: {alert.resolution.evidenceRef}</div>
                        {alert.resolution.firewallRule && <div>Firewall rule: <code>{alert.resolution.firewallRule}</code></div>}
                        <div>Submitted by: {alert.resolution.submittedBy} · {alert.resolution.submittedAt ? new Date(alert.resolution.submittedAt).toLocaleString() : "time unavailable"}</div>
                        {alert.resolution.verificationNote && <div>Verification note: {alert.resolution.verificationNote}</div>}
                      </div>
                    </td>
                  </tr>
                )}
              </React.Fragment>
            ))}
            {events.map((event, index) => (
              <tr className="historical-row" key={event.threat_id ?? event.event_id ?? `event-${index}`}>
                <td><strong>{event.attack_type ?? event.threat_type ?? "Threat event"}</strong><span className="table-secondary">{event.threat_id ?? event.event_id ?? "Historical feed item"}</span></td>
                <td>{event.source_ip ?? event.source_operator ?? "—"}</td>
                <td><span className={`severity-pill ${String(event.severity ?? "unknown").toLowerCase()}`}>{event.severity ?? "unknown"}</span></td>
                <td>{Number.isFinite(Number(event.confidence)) ? `${Math.round(Number(event.confidence) * 100)}%` : "—"}</td>
                <td><StatusBadge status={event.status ?? "new"} /></td>
                <td><span className="readonly-label">Threat feed · read only</span></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {!alerts.length && !events.length && (
        <div className="empty-state">
          <span className="empty-icon"><Icon name="alert" size={20} /></span>
          <strong>No alert signals yet</strong>
          <span>Run the threat analyzer to generate an alert and enable live triage actions.</span>
        </div>
      )}
    </section>
  );
}

function StatusBadge({ status }) {
  const normalized = String(status ?? "new").toLowerCase().replaceAll(" ", "_");
  const pendingStyle = normalized === "pending_verification"
    ? { backgroundColor: "#fff2cc", border: "1px solid #e5b94c", color: "#704b00" }
    : undefined;
  return <span className={`status-badge status-${normalized}`} style={pendingStyle}>{normalized.replaceAll("_", " ")}</span>;
}

function StixFeed({ objects, alerts, error, onRefresh, refreshing }) {
  const [copiedId, setCopiedId] = useState("");
  const [copyError, setCopyError] = useState("");
  const indicators = objects.filter((object) => object.type === "indicator");
  const mitigations = objects.filter((object) => object.type === "course-of-action");
  const alertByIndicator = useMemo(
    () => new Map(alerts.map((alert) => [alert.stix_indicator_id, alert])),
    [alerts],
  );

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

  function exportBundle() {
    const bundle = {
      type: "bundle",
      id: `bundle--${createUuid()}`,
      objects,
    };
    downloadJson(bundle, "federated-telecom-stix-bundle.json");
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
      {error && <div className="panel-warning"><Icon name="alert" size={15} />Indicator feed: {error}</div>}
      {copyError && <div className="inline-error" role="alert">{copyError}</div>}
      <div className="stix-feed-meta">
        <span><span className="tiny-dot" /> STIX 2.1 BUNDLE</span><button className="subtle-action" onClick={onRefresh} disabled={refreshing}><Icon name="refresh" size={14} />Refresh</button>
      </div>
      {!objects.length ? (
        <div className="empty-state stix-empty">
          <span className="empty-icon"><Icon name="shield" size={20} /></span>
          <strong>No STIX objects in feed</strong>
          <span>Indicators and verified mitigation playbooks will appear here.</span>
        </div>
      ) : (
        <div className="indicator-list">
          {indicators.map((indicator) => {
            const alert = alertByIndicator.get(indicator.id);
            const expiry = indicator.valid_until ? new Date(indicator.valid_until) : null;
            const expired = expiry && !Number.isNaN(expiry.getTime()) && expiry.getTime() < Date.now();
            return (
              <article className="indicator-card" key={indicator.id}>
                <div className="indicator-card-top">
                  <div><span className="indicator-type">{(indicator.labels?.[0] ?? "indicator").replaceAll("_", " ")}</span><span className="indicator-id">{indicator.id}</span></div>
                  <button className="copy-button" onClick={() => copyObject(indicator)} type="button">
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
          })}
          {mitigations.map((mitigation) => (
            <article className="indicator-card" key={mitigation.id}>
              <div className="indicator-card-top">
                <div><span className="indicator-type">VERIFIED MITIGATION</span><span className="indicator-id">{mitigation.id}</span></div>
                <button className="copy-button" onClick={() => copyObject(mitigation)} type="button">
                  <Icon name={copiedId === mitigation.id ? "check" : "copy"} size={14} />
                  {copiedId === mitigation.id ? "Copied" : "Copy JSON"}
                </button>
              </div>
              <p className="indicator-name">{mitigation.name}</p>
              <div className="pattern-box">
                <span>REMEDIATION PLAYBOOK</span>
                <pre className="json-preview">{mitigation.description}</pre>
              </div>
              <div className="indicator-properties">
                <div><span>Verified by</span><strong>{mitigation.x_fti_verification?.verified_by ?? "—"}</strong></div>
                <div><span>Verified at</span><strong>{mitigation.x_fti_verification?.verified_at ? new Date(mitigation.x_fti_verification.verified_at).toLocaleString() : "—"}</strong></div>
              </div>
            </article>
          ))}
        </div>
      )}
      <div className="stix-footnote"><Icon name="lock" size={13} /> Indicators are signed on analysis; verified mitigations include resolution proof.</div>
    </section>
  );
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
