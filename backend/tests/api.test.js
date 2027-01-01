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
const operatorAToken = jwt.sign(
  { role: "analyst", operatorId: "op-a" },
  process.env.JWT_SECRET,
  { subject: "operator-a-analyst", issuer: "federated-telecom-api", audience: "soc" },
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

async function createOwnedMitigation(appInstance, token, tlpLevel, suffix) {
  const analyzed = await request(appInstance, "/api/threats/analyze", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      source_ip: "198.51.100.23",
      target: `operator-a-${suffix}`,
      threat_type: "ddos",
      payload: { sample: suffix },
    }),
    token,
  });
  assert.equal(analyzed.response.status, 201);
  const pending = await request(appInstance, `/api/alerts/${analyzed.body.alert.alert_id}/triage`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      status: "pending_verification",
      resolution: {
        actionType: "IP Blocklisted",
        remediationSteps: "Block the source at the edge.",
        evidenceRef: `proof-${suffix}`,
        tlpLevel,
        shareAnonymized: true,
      },
    }),
    token,
  });
  assert.equal(pending.response.status, 200);
  const approved = await request(appInstance, `/api/alerts/${analyzed.body.alert.alert_id}/verify`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ decision: "approve" }),
  });
  assert.equal(approved.response.status, 200);
  return approved.body.course_of_action;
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

test("protects TAXII discovery and collection metadata with feed authentication", async () => {
  const previousKeys = process.env.OPERATOR_API_KEYS;
  const previousSingleKey = process.env.OPERATOR_API_KEY;
  process.env.OPERATOR_API_KEYS = JSON.stringify({
    operator_a: "taxii-op-a-test-key",
    operator_b: "taxii-op-b-test-key",
  });
  delete process.env.OPERATOR_API_KEY;
  try {
    const store = new MongoStore({ uri: "", databaseName: "taxii-discovery-test" });
    await store.connect();
    const taxiiApp = createApp({ artifacts, mongoStore: store });
    const unauthenticated = await request(taxiiApp, "/taxii2/", { auth: false });
    assert.equal(unauthenticated.response.status, 401);
    assert.match(unauthenticated.response.headers.get("content-type"), /application\/taxii\+json;version=2\.1/);

    const discovery = await request(taxiiApp, "/taxii2/", {
      auth: false,
      headers: { "x-operator-key": "taxii-op-a-test-key" },
    });
    assert.equal(discovery.response.status, 200);
    assert.equal(discovery.response.headers.get("content-type"), "application/taxii+json;version=2.1");
    assert.equal(discovery.body.default, "/taxii2/fti/");
    assert.deepEqual(discovery.body.api_roots, ["/taxii2/fti/"]);

    const jwtDiscovery = await request(taxiiApp, "/taxii2/", { token: analystToken });
    assert.equal(jwtDiscovery.response.status, 200);
    assert.equal(jwtDiscovery.body.default, "/taxii2/fti/");

    const collections = await request(taxiiApp, "/taxii2/fti/collections/", {
      headers: { "x-operator-key": "taxii-op-a-test-key" },
    });
    assert.deepEqual(
      collections.body.collections.map((collection) => collection.id),
      ["mitigations", "indicators", "all"],
    );
    assert.ok(collections.body.collections.every((collection) =>
      collection.can_read && !collection.can_write &&
      collection.media_types.includes("application/stix+json;version=2.1")));
  } finally {
    if (previousKeys === undefined) delete process.env.OPERATOR_API_KEYS;
    else process.env.OPERATOR_API_KEYS = previousKeys;
    if (previousSingleKey === undefined) delete process.env.OPERATOR_API_KEY;
    else process.env.OPERATOR_API_KEY = previousSingleKey;
  }
});

test("enforces cross-operator and same-operator TLP isolation on TAXII pulls", async () => {
  const previousKeys = process.env.OPERATOR_API_KEYS;
  const previousSingleKey = process.env.OPERATOR_API_KEY;
  process.env.OPERATOR_API_KEYS = JSON.stringify({
    operator_a: "taxii-owner-op-a-secret",
    operator_b: "taxii-peer-op-b-secret",
  });
  delete process.env.OPERATOR_API_KEY;
  try {
    const store = new MongoStore({ uri: "", databaseName: "taxii-isolation-test" });
    await store.connect();
    const taxiiApp = createApp({ artifacts, mongoStore: store });
    const mitigations = [];
    for (const tlpLevel of ["TLP:GREEN", "TLP:AMBER", "TLP:AMBER+STRICT", "TLP:RED"]) {
      mitigations.push(await createOwnedMitigation(taxiiApp, operatorAToken, tlpLevel, tlpLevel));
    }

    const peerPull = await request(
      taxiiApp,
      "/taxii2/fti/collections/mitigations/objects/?includeRestricted=true",
      { auth: false, headers: { "x-operator-key": "taxii-peer-op-b-secret" } },
    );
    assert.equal(peerPull.response.status, 200);
    const peerCourses = peerPull.body.objects.filter((object) => object.type === "course-of-action");
    assert.deepEqual(peerCourses.map((object) => object.labels[0]), ["TLP:GREEN"]);
    assert.equal(peerPull.body.objects.some((object) => "privateVault" in object), false);
    assert.equal(peerPull.body.objects.some((object) => "originOperatorId" in object), false);
    assert.equal(peerCourses[0].x_fti_verification.originLabel, "Verified Peer Operator");
    const peerRelationships = peerPull.body.objects.filter((object) => object.type === "relationship");
    assert.deepEqual(peerRelationships.map((object) => object.source_ref), [peerCourses[0].id]);
    assert.equal(peerPull.body.objects.some((object) =>
      object.type === "relationship" &&
      !peerPull.body.objects.some((candidate) => candidate.id === object.source_ref)), false);

    const ownerPull = await request(
      taxiiApp,
      "/taxii2/fti/collections/mitigations/objects/",
      { auth: false, headers: { "x-operator-key": "taxii-owner-op-a-secret" } },
    );
    const ownerLevels = ownerPull.body.objects
      .filter((object) => object.type === "course-of-action")
      .map((object) => object.labels[0])
      .sort();
    assert.deepEqual(ownerLevels, ["TLP:AMBER", "TLP:AMBER+STRICT", "TLP:GREEN"]);
    assert.equal(ownerPull.body.objects.some((object) =>
      object.type === "relationship" &&
      object.source_ref === mitigations[3].id), false);
  } finally {
    if (previousKeys === undefined) delete process.env.OPERATOR_API_KEYS;
    else process.env.OPERATOR_API_KEYS = previousKeys;
    if (previousSingleKey === undefined) delete process.env.OPERATOR_API_KEY;
    else process.env.OPERATOR_API_KEY = previousSingleKey;
  }
});

test("filters and paginates TAXII envelopes deterministically", async () => {
  const previousKeys = process.env.OPERATOR_API_KEYS;
  const previousSingleKey = process.env.OPERATOR_API_KEY;
  process.env.OPERATOR_API_KEYS = JSON.stringify({ operator_a: "taxii-pagination-key" });
  delete process.env.OPERATOR_API_KEY;
  try {
    const store = new MongoStore({ uri: "", databaseName: "taxii-pagination-test" });
    await store.connect();
    const taxiiApp = createApp({ artifacts, mongoStore: store });
    const first = await createOwnedMitigation(taxiiApp, operatorAToken, "TLP:GREEN", "page-one");
    await new Promise((resolve) => setTimeout(resolve, 10));
    const second = await createOwnedMitigation(taxiiApp, operatorAToken, "TLP:GREEN", "page-two");
    await new Promise((resolve) => setTimeout(resolve, 10));
    const third = await createOwnedMitigation(taxiiApp, operatorAToken, "TLP:GREEN", "page-three");
    const headers = { "x-operator-key": "taxii-pagination-key" };
    const firstPage = await request(
      taxiiApp,
      "/taxii2/fti/collections/mitigations/objects/?match%5Btype%5D=course-of-action&limit=1",
      { auth: false, headers },
    );
    assert.equal(firstPage.body.objects.length, 1);
    assert.equal(firstPage.body.more, true);
    assert.equal(firstPage.body.objects[0].id, first.id);
    assert.ok(firstPage.body.next);
    assert.ok(firstPage.response.headers.get("X-TAXII-Date-Added-First"));
    assert.ok(firstPage.response.headers.get("X-TAXII-Date-Added-Last"));

    const secondPage = await request(
      taxiiApp,
      `/taxii2/fti/collections/mitigations/objects/?match%5Btype%5D=course-of-action&limit=1&next=${firstPage.body.next}`,
      { auth: false, headers },
    );
    assert.equal(secondPage.body.objects[0].id, second.id);
    assert.equal(secondPage.body.more, true);

    const incremental = await request(
      taxiiApp,
      `/taxii2/fti/collections/mitigations/objects/?added_after=${encodeURIComponent(first.created)}&match%5Btype%5D=course-of-action&limit=10`,
      { auth: false, headers },
    );
    assert.deepEqual(incremental.body.objects.map((object) => object.id), [second.id, third.id]);
  } finally {
    if (previousKeys === undefined) delete process.env.OPERATOR_API_KEYS;
    else process.env.OPERATOR_API_KEYS = previousKeys;
    if (previousSingleKey === undefined) delete process.env.OPERATOR_API_KEY;
    else process.env.OPERATOR_API_KEY = previousSingleKey;
  }
});

test("persists scoped fetch audit entries for TAXII, exports, and signature checks", async () => {
  const previousKeys = process.env.OPERATOR_API_KEYS;
  const previousSingleKey = process.env.OPERATOR_API_KEY;
  process.env.OPERATOR_API_KEYS = JSON.stringify({
    operator_a: "taxii-audit-op-a-secret",
    operator_b: "taxii-audit-op-b-secret",
  });
  delete process.env.OPERATOR_API_KEY;
  try {
    const store = new MongoStore({ uri: "", databaseName: "taxii-audit-test" });
    await store.connect();
    const taxiiApp = createApp({ artifacts, mongoStore: store });
    const green = await createOwnedMitigation(taxiiApp, operatorAToken, "TLP:GREEN", "audit-green");
    await createOwnedMitigation(taxiiApp, operatorAToken, "TLP:AMBER", "audit-amber");
    await createOwnedMitigation(taxiiApp, operatorAToken, "TLP:RED", "audit-red");

    const pull = await request(taxiiApp, "/taxii2/fti/collections/mitigations/objects/?limit=20", {
      auth: false,
      headers: { "x-operator-key": "taxii-audit-op-b-secret" },
    });
    assert.equal(pull.body.objects.filter((object) => object.type === "course-of-action").length, 1);
    assert.equal(pull.body.objects.find((object) => object.type === "course-of-action").id, green.id);
    const bundle = await request(taxiiApp, "/api/stix/bundle");
    assert.equal(bundle.response.status, 200);
    const verified = await request(taxiiApp, "/api/stix/verify-playbook", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ id: green.id }),
    });
    assert.equal(verified.body.valid, true);

    const adminAudit = await request(taxiiApp, "/api/audit/fetches?limit=200");
    const fetches = adminAudit.body.fetches;
    const taxiiFetch = fetches.find((entry) => entry.channel === "taxii2");
    const bundleExport = fetches.find((entry) => entry.channel === "stix_bundle_export");
    const signatureCheck = fetches.find((entry) => entry.channel === "verify_playbook");
    assert.ok(taxiiFetch);
    assert.equal(taxiiFetch.requesterOperatorId, "op-b");
    assert.equal(taxiiFetch.returnedCount, pull.body.objects.length);
    assert.equal(taxiiFetch.blockedCount, 4);
    assert.ok(bundleExport);
    assert.equal(bundleExport.returnedCount, bundle.body.objects.length);
    assert.equal(bundleExport.blockedCount, 2);
    assert.ok(signatureCheck);
    assert.equal(signatureCheck.returnedIds[0], green.id);
    assert.ok(fetches.every((entry) => entry.retentionPolicy === "dpdp-1yr-log-retention"));
    assert.doesNotMatch(JSON.stringify(adminAudit.body), /taxii-audit-op-[ab]-secret/);

    await request(taxiiApp, "/taxii2/fti/collections/mitigations/objects/?limit=20", {
      auth: false,
      headers: { "x-operator-key": "taxii-audit-op-a-secret" },
    });
    const analystAudit = await request(taxiiApp, "/api/audit/fetches?limit=200", {
      token: operatorAToken,
    });
    assert.ok(analystAudit.body.fetches.length > 0);
    assert.ok(analystAudit.body.fetches.every((entry) =>
      entry.requesterOperatorId === "op-a"));
    assert.equal(analystAudit.body.fetches.some((entry) =>
      entry.requesterOperatorId === "op-b"), false);
  } finally {
    if (previousKeys === undefined) delete process.env.OPERATOR_API_KEYS;
    else process.env.OPERATOR_API_KEYS = previousKeys;
    if (previousSingleKey === undefined) delete process.env.OPERATOR_API_KEY;
    else process.env.OPERATOR_API_KEY = previousSingleKey;
  }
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
