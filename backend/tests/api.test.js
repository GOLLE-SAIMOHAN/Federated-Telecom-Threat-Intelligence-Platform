import assert from "node:assert/strict";
import test from "node:test";
import jwt from "jsonwebtoken";
import { createApp } from "../src/app.js";
import { runInference } from "../src/inferenceRunner.js";
import { MongoStore } from "../src/mongoStore.js";

process.env.JWT_SECRET = "test-jwt-secret-for-backend-tests-32";
process.env.DEMO_LOGIN_PASSWORD = "test-password";
delete process.env.SOC_USERS;

const authToken = jwt.sign(
  { role: "admin" },
  process.env.JWT_SECRET,
  { subject: "test-admin", issuer: "federated-telecom-api", audience: "soc" },
);
const analystToken = jwt.sign(
  { role: "analyst" },
  process.env.JWT_SECRET,
  { subject: "test-analyst", issuer: "federated-telecom-api", audience: "soc" },
);

const artifacts = {
  centralized: { model: "RandomForestClassifier", metrics: { accuracy: 0.9 } },
  federated: {
    iid: { configuration: { clients: ["Operator A"], partition_mode: "iid", rounds: 5 } },
    non_iid: { configuration: { clients: ["Operator A"], partition_mode: "non_iid", rounds: 5 } },
  },
  summary: {
    artifact_type: "simulated_model_generated_detection_summary",
    event_count: 2,
    grouped_by: ["operator", "attack_type", "severity", "status"],
    groups: [
      {
        operator: "Operator A",
        attack_type: "DDoS",
        severity: "high",
        status: "new",
        event_count: 2,
      },
    ],
  },
  events: [
    {
      threat_id: "threat-1",
      attack_type: "DDoS",
      severity: "high",
      confidence: 0.9,
      source_operator: "Operator A",
      status: "new",
    },
    {
      threat_id: "threat-2",
      attack_type: "DDoS",
      severity: "high",
      confidence: 0.8,
      source_operator: "Operator A",
      status: "new",
    },
  ],
  boundedEvents: [
    {
      threat_id: "threat-1",
      attack_type: "DDoS",
      severity: "high",
      confidence: 0.9,
      source_operator: "Operator A",
      status: "new",
    },
    {
      threat_id: "threat-2",
      attack_type: "DDoS",
      severity: "high",
      confidence: 0.8,
      source_operator: "Operator A",
      status: "new",
    },
  ],
};

const app = createApp({
  artifacts,
  mongoStore: { status: () => ({ configured: false, connected: false, error: null }) },
});

async function request(appInstance, path, options = {}) {
  const server = appInstance.listen(0);
  await new Promise((resolve) => server.once("listening", resolve));
  const address = server.address();
  const { auth, token, ...fetchOptions } = options;
  const headers = { authorization: `Bearer ${token ?? authToken}`, ...fetchOptions.headers };
  if (auth === false) delete headers.authorization;
  const response = await fetch(`http://127.0.0.1:${address.port}${path}`, {
    ...fetchOptions,
    headers,
  });
  const body = await response.json();
  await new Promise((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
  return { response, body };
}

async function get(path, options) {
  return request(app, path, options);
}

test("serves health and actual federated data", async () => {
  const health = await get("/api/health");
  assert.equal(health.response.status, 200);
  assert.equal(health.body.status, "ok");

  const federated = await get("/api/federated");
  assert.equal(federated.body.iid.configuration.rounds, 5);
});

test("validates bounded threat limit and supports lookup", async () => {
  const threats = await get("/api/threats?limit=1");
  assert.equal(threats.body.threats.length, 1);

  const invalid = await get("/api/threats?limit=0");
  assert.equal(invalid.response.status, 400);

  const detail = await get("/api/threats/threat-1");
  assert.equal(detail.body.threat_id, "threat-1");
});

test("requires a bearer token for SOC routes", async () => {
  const result = await get("/api/threats", { auth: false });
  assert.equal(result.response.status, 401);
});

test("accepts only public IPv4 source indicators", async () => {
  const store = new MongoStore({ uri: "", databaseName: "source-ip-test" });
  await store.connect();
  const sourceIpApp = createApp({ artifacts, mongoStore: store });
  for (const source_ip of ["+91 987654321", "10.14.22.5"]) {
    const invalid = await request(sourceIpApp, "/api/threats/analyze", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        source_ip,
        target: "core-network",
        threat_type: "ddos",
        payload: {},
      }),
    });
    assert.equal(invalid.response.status, 400);
    assert.match(invalid.body.error, /valid public IPv4 address/);
  }

  const documentationIp = await request(sourceIpApp, "/api/threats/analyze", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      source_ip: "198.51.100.23",
      target: "core-network",
      threat_type: "ddos",
      payload: {},
    }),
  });
  assert.equal(documentationIp.response.status, 201);
  assert.match(documentationIp.body.stix_indicator.pattern, /198\.51\.100\.23/);
});

test("supports configured demo login and persists analysis, triage, and STIX in memory", async () => {
  const login = await get("/api/auth/login", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ username: "analyst", password: "test-password" }),
    auth: false,
  });
  assert.equal(login.response.status, 200);
  assert.equal(login.body.role, "analyst");
  assert.ok(login.body.token);

  const store = new MongoStore({ uri: "", databaseName: "test" });
  await store.connect();
  const featureApp = createApp({ artifacts, mongoStore: store });
  const analyzed = await request(featureApp, "/api/threats/analyze", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      source_ip: "203.0.113.10",
      target: "core-network",
      threat_type: "malware",
      payload: { sample: "suspicious" },
    }),
  });
  assert.equal(analyzed.response.status, 201);
  assert.ok(Number.isInteger(analyzed.body.alert.risk_score));
  assert.equal(analyzed.body.alert.stix_indicator_id, analyzed.body.stix_indicator.id);
  assert.equal(analyzed.body.signature.algorithm, "HMAC-SHA-256");
  assert.equal(analyzed.body.privacyCheck.passed, true);
  assert.ok(Date.parse(analyzed.body.stix_indicator.valid_until) > Date.now());

  const proof = {
    actionType: "IP Blocklisted",
    remediationSteps: "Blocked the malicious source at the network edge.",
    evidenceRef: "FW-RULE-402",
  };
  const missingProof = await request(featureApp, `/api/alerts/${analyzed.body.alert.alert_id}/triage`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ status: "resolved" }),
    token: analystToken,
  });
  assert.equal(missingProof.response.status, 400);

  const resolution = await request(featureApp, `/api/alerts/${analyzed.body.alert.alert_id}/triage`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ status: "resolved", resolution: proof }),
    token: analystToken,
  });
  assert.equal(resolution.response.status, 200);
  assert.equal(resolution.body.alert.status, "pending_verification");
  assert.equal(resolution.body.alert.resolution.submittedBy, "Verified Peer Operator");
  assert.equal(
    resolution.body.alert.resolution.firewallRule,
    "iptables -A INPUT -s 203.0.113.10 -j DROP",
  );

  const analystVerification = await request(featureApp, `/api/alerts/${analyzed.body.alert.alert_id}/verify`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ decision: "approve" }),
    token: analystToken,
  });
  assert.equal(analystVerification.response.status, 403);

  const approved = await request(featureApp, `/api/alerts/${analyzed.body.alert.alert_id}/verify`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ decision: "approve", note: "Evidence reviewed." }),
  });
  assert.equal(approved.response.status, 200);
  assert.equal(approved.body.alert.status, "resolved");
  assert.equal(approved.body.alert.resolution.verifiedBy, "test-admin");
  assert.equal(approved.body.course_of_action.type, "course-of-action");
  assert.doesNotMatch(approved.body.course_of_action.description, /FW-RULE-402/);
  assert.equal(approved.body.course_of_action.x_fti_playbook.spec_version, "cacao-2.0");
  assert.deepEqual(approved.body.course_of_action.x_fti_openc2.target.ipv4_net, ["203.0.113.10/32"]);
  assert.ok(approved.body.course_of_action.labels.includes("TLP:GREEN"));
  const playbookVerification = await request(featureApp, "/api/stix/verify-playbook", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ courseOfAction: approved.body.course_of_action }),
  });
  assert.equal(playbookVerification.body.valid, true);
  assert.equal(playbookVerification.body.algorithm, "HMAC-SHA256");
  const tamperedCourse = structuredClone(approved.body.course_of_action);
  tamperedCourse.x_fti_playbook.name = "Altered playbook";
  const tamperedVerification = await request(featureApp, "/api/stix/verify-playbook", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ courseOfAction: tamperedCourse }),
  });
  assert.equal(tamperedVerification.body.valid, false);
  assert.equal(approved.body.relationship.type, "relationship");
  assert.equal(approved.body.relationship.relationship_type, "mitigates");
  assert.equal(approved.body.relationship.source_ref, approved.body.course_of_action.id);
  assert.equal(approved.body.relationship.target_ref, analyzed.body.stix_indicator.id);

  await store.createAlert({
    ...analyzed.body.alert,
    alert_id: "older-alert",
    created_at: new Date("2020-01-01T00:00:00.000Z"),
  });
  const listedAlerts = await request(featureApp, "/api/alerts");
  assert.equal(listedAlerts.response.status, 200);
  assert.equal(listedAlerts.body.alerts.length, 2);
  assert.equal(listedAlerts.body.alerts[0].alert_id, analyzed.body.alert.alert_id);
  assert.equal(listedAlerts.body.alerts[1].alert_id, "older-alert");
  assert.equal(listedAlerts.body.alerts[0].privateVault.submittedBy, "test-analyst");

  const analystAlerts = await request(featureApp, "/api/alerts", { token: analystToken });
  const analystCreatedAlert = analystAlerts.body.alerts.find(
    (alert) => alert.alert_id === analyzed.body.alert.alert_id,
  );
  assert.equal("privateVault" in analystCreatedAlert, false);
  assert.match(analystCreatedAlert.sharedProof.evidenceHash, /^[a-f0-9]{64}$/);

  const triaged = await request(featureApp, "/api/alerts/older-alert/triage", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ status: "acknowledged", note: "Reviewed" }),
  });
  assert.equal(triaged.body.alert.status, "acknowledged");
  assert.equal(triaged.body.alert.note, "Reviewed");

  const rejectedProof = await request(featureApp, "/api/alerts/older-alert/triage", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ status: "pending_verification", resolution: proof }),
    token: analystToken,
  });
  assert.equal(rejectedProof.body.alert.status, "pending_verification");
  const rejected = await request(featureApp, "/api/alerts/older-alert/verify", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ decision: "reject", note: "Attach the change ticket." }),
  });
  assert.equal(rejected.body.alert.status, "acknowledged");
  assert.equal(rejected.body.alert.resolution.verificationNote, "Attach the change ticket.");

  const bundle = await request(featureApp, "/api/stix/indicators");
  assert.equal(bundle.body.type, "bundle");
  assert.equal(bundle.body.objects.length, 3);
  assert.deepEqual(
    bundle.body.objects.map((object) => object.type).sort(),
    ["course-of-action", "indicator", "relationship"],
  );
  assert.ok(bundle.body.objects.every((object) => object.spec_version === "2.1"));
  assert.equal(bundle.body.x_fti_export_meta.excludedRestrictedCount, 0);
});

test("scrubs shared analysis and triage data while keeping private proof in the admin vault", async () => {
  const store = new MongoStore({ uri: "", databaseName: "privacy-test" });
  await store.connect();
  const privacyApp = createApp({ artifacts, mongoStore: store });
  const rawTarget = "Contact alice@example.com at +91 9876543210; device 123456789012345 via gw.core.internal (10.20.30.40), test 198.51.100.23";
  const analyzed = await request(privacyApp, "/api/threats/analyze", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      source_ip: "198.51.100.23",
      target: rawTarget,
      threat_type: "ddos",
      payload: {
        context: "Bearer abcdefghijklmnop from 192.168.1.22 and 203.0.113.8",
      },
    }),
    token: analystToken,
  });
  assert.equal(analyzed.response.status, 201);
  assert.match(analyzed.body.alert.target, /\[REDACTED_EMAIL\]/);
  assert.match(analyzed.body.alert.target, /\[REDACTED_PHONE\]/);
  assert.match(analyzed.body.alert.target, /\[REDACTED_DEVICE_ID\]/);
  assert.match(analyzed.body.alert.target, /\[INTERNAL_HOST\]/);
  assert.match(analyzed.body.alert.target, /\[INTERNAL_IP\]/);
  assert.match(analyzed.body.alert.target, /198\.51\.100\.23/);
  assert.match(analyzed.body.alert.payload.context, /\[REDACTED_CREDENTIAL\]/);
  assert.match(analyzed.body.alert.payload.context, /203\.0\.113\.8/);
  assert.ok(analyzed.body.privacyCheck.redactionCount >= 6);

  const rawRemediationSteps = "Notify bob@example.com; contain via 10.1.2.3 and 198.51.100.23 using +91 9876543210.";
  const rawEvidenceRef = "ticket-987654321012345 for 192.168.8.4";
  const triaged = await request(privacyApp, `/api/alerts/${analyzed.body.alert.alert_id}/triage`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      status: "pending_verification",
      resolution: {
        actionType: "IP Blocklisted",
        remediationSteps: rawRemediationSteps,
        evidenceRef: rawEvidenceRef,
        tlpLevel: "TLP:GREEN",
        shareAnonymized: true,
      },
    }),
    token: analystToken,
  });
  assert.equal(triaged.response.status, 200);
  assert.equal(triaged.body.privacyCheck.passed, true);
  assert.match(triaged.body.alert.resolution.remediationSteps, /\[REDACTED_EMAIL\]/);
  assert.match(triaged.body.alert.resolution.remediationSteps, /\[INTERNAL_IP\]/);
  assert.match(triaged.body.alert.resolution.remediationSteps, /\[REDACTED_PHONE\]/);
  assert.doesNotMatch(JSON.stringify(triaged.body.alert), /ticket-987654321012345|bob@example\.com/);
  assert.match(triaged.body.alert.sharedProof.evidenceHash, /^[a-f0-9]{64}$/);
  assert.equal(triaged.body.alert.sharedProof.originLabel, "Verified Peer Operator");
  assert.equal(triaged.body.alert.privateVault, undefined);

  const analystAlerts = await request(privacyApp, "/api/alerts", { token: analystToken });
  const analystAlert = analystAlerts.body.alerts[0];
  assert.equal(analystAlert.privateVault, undefined);
  assert.match(analystAlert.sharedProof.evidenceHash, /^[a-f0-9]{64}$/);
  const adminAlerts = await request(privacyApp, "/api/alerts");
  const adminAlert = adminAlerts.body.alerts[0];
  assert.equal(adminAlert.privateVault.rawTarget, rawTarget);
  assert.equal(adminAlert.privateVault.rawRemediationSteps, rawRemediationSteps);
  assert.equal(adminAlert.privateVault.rawEvidenceRef, rawEvidenceRef);
});

test("enforces TLP restrictions on shared STIX bundle exports", async () => {
  const store = new MongoStore({ uri: "", databaseName: "tlp-test" });
  await store.connect();
  const tlpApp = createApp({ artifacts, mongoStore: store });
  for (const tlpLevel of ["TLP:RED", "TLP:AMBER+STRICT", "TLP:GREEN", "TLP:CLEAR"]) {
    const analyzed = await request(tlpApp, "/api/threats/analyze", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        source_ip: "198.51.100.23",
        target: `gateway-${tlpLevel.toLowerCase()}`,
        threat_type: "ddos",
        payload: { sample: "shared proof" },
      }),
    });
    const resolved = await request(tlpApp, `/api/alerts/${analyzed.body.alert.alert_id}/triage`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        status: "resolved",
        resolution: {
          actionType: "IP Blocklisted",
          remediationSteps: "Block source at the edge.",
          evidenceRef: `proof-${tlpLevel}`,
          tlpLevel,
          shareAnonymized: true,
        },
      }),
    });
    assert.equal(resolved.response.status, 200);
  }

  const shared = await request(tlpApp, "/api/stix/bundle");
  const sharedMitigations = shared.body.objects.filter((object) => object.type === "course-of-action");
  assert.deepEqual(
    sharedMitigations.map((object) => object.labels[0]).sort(),
    ["TLP:CLEAR", "TLP:GREEN"],
  );
  assert.equal(shared.body.x_fti_export_meta.excludedRestrictedCount, 4);

  const restrictedAdmin = await request(tlpApp, "/api/stix/bundle?includeRestricted=true");
  assert.equal(
    restrictedAdmin.body.objects.filter((object) => object.type === "course-of-action").length,
    4,
  );
  const restrictedAnalyst = await request(tlpApp, "/api/stix/bundle?includeRestricted=true", {
    token: analystToken,
  });
  assert.equal(restrictedAnalyst.body.x_fti_export_meta.excludedRestrictedCount, 4);
  assert.equal(
    restrictedAnalyst.body.objects.some((object) =>
      object.type === "course-of-action" && ["TLP:RED", "TLP:AMBER+STRICT"].includes(object.labels[0])),
    false,
  );
});

test("accepts operator reports only with a configured operator key", async () => {
  process.env.OPERATOR_API_KEYS = JSON.stringify({ operator_a: "test-operator-key" });
  const store = new MongoStore({ uri: "", databaseName: "test" });
  await store.connect();
  const operatorApp = createApp({ artifacts, mongoStore: store });
  const result = await request(operatorApp, "/api/operator/report", {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-operator-key": "test-operator-key",
    },
    body: JSON.stringify({ event: "telemetry" }),
    auth: false,
  });
  delete process.env.OPERATOR_API_KEYS;
  assert.equal(result.response.status, 201);
  assert.equal(result.body.report.operator, "operator_a");
});

test("returns an honest empty threat list when no events are available", async () => {
  const emptyApp = createApp({
    artifacts: { ...artifacts, events: [], boundedEvents: [], summary: { ...artifacts.summary, event_count: 0 } },
    mongoStore: { status: () => ({ configured: false, connected: false, error: null }) },
  });
  const empty = await request(emptyApp, "/api/threats");
  assert.equal(empty.response.status, 200);
  assert.deepEqual(empty.body.threats, []);
});

test("accepts a validated CSV detection request", async () => {
  const detectionApp = createApp({
    artifacts,
    mongoStore: { status: () => ({ configured: false, connected: false, error: null }) },
    inference: async () => ({
      model_version: "federated_iid_rounds_5",
      processed_rows: 1,
      benign_count: 1,
      attack_count: 0,
      predictions: [{ row_number: 2, predicted_class: "benign", model_score: 0.99 }],
      summary: [{ predicted_class: "benign", count: 1 }],
      attack_events: [],
    }),
  });
  const result = await request(detectionApp, "/api/detection", {
    method: "POST",
    headers: { "content-type": "text/csv" },
    body: "ip.len,tcp.port\n1,2\n",
  });
  assert.equal(result.response.status, 200);
  assert.equal(result.body.processed_rows, 1);
});

test("logs sanitized malformed upstream response diagnostics", async () => {
  const previousUrl = process.env.INFERENCE_URL;
  const previousApiKey = process.env.INFERENCE_API_KEY;
  const previousFetch = globalThis.fetch;
  const previousError = console.error;
  const logs = [];
  process.env.INFERENCE_URL = "http://inference.test";
  process.env.INFERENCE_API_KEY = "test-key";
  globalThis.fetch = async () => new Response(
    '<html>token=do-not-log api_key=also-secret ' + "x".repeat(400),
    { status: 502, statusText: "Bad Gateway", headers: { "content-type": "text/plain" } },
  );
  console.error = (...args) => logs.push(args.join(" "));

  try {
    await assert.rejects(
      runInference("ip.len,tcp.port\n1,2\n", "request-diagnostic-test"),
      (error) => error.code === "INFERENCE_INVALID_RESPONSE" && error.statusCode === 503,
    );
  } finally {
    console.error = previousError;
    globalThis.fetch = previousFetch;
    if (previousUrl === undefined) delete process.env.INFERENCE_URL;
    else process.env.INFERENCE_URL = previousUrl;
    if (previousApiKey === undefined) delete process.env.INFERENCE_API_KEY;
    else process.env.INFERENCE_API_KEY = previousApiKey;
  }

  const diagnostic = logs.map((entry) => JSON.parse(entry)).find(
    (entry) => entry.event === "inference_invalid_response",
  );
  assert.ok(diagnostic);
  assert.equal(diagnostic.request_id, "request-diagnostic-test");
  assert.equal(diagnostic.status, 502);
  assert.equal(diagnostic.content_type, "text/plain");
  assert.ok(diagnostic.response_body_length > 300);
  assert.ok(diagnostic.response_body_preview.length <= 300);
  assert.doesNotMatch(diagnostic.response_body_preview, /do-not-log|also-secret|test-key/);
});
