import cors from "cors";
import { createHash, createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import express from "express";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import jwt from "jsonwebtoken";
import { isIP } from "node:net";
import { runInference } from "./inferenceRunner.js";

function publicDetectionError(error) {
  const message = error instanceof Error ? error.message : "";
  if (/^(CSV|Missing required|Column '.*' contains|The CSV)/.test(message)) return message;
  return "Detection service could not process the uploaded CSV.";
}

function requestId(request) {
  const supplied = request.get("X-Request-ID")?.trim();
  return supplied && /^[A-Za-z0-9._:-]{1,128}$/.test(supplied) ? supplied : randomUUID();
}

function logDetection(level, event, details = {}) {
  console[level](JSON.stringify({ service: "backend", event, ...details }));
}

function queryStringValue(value) {
  return typeof value === "string" ? value : null;
}

function stableStringify(value) {
  if (Array.isArray(value)) return `[${value.map(stableStringify).join(",")}]`;
  if (value && typeof value === "object") {
    return `{${Object.keys(value).sort().map((key) =>
      `${JSON.stringify(key)}:${stableStringify(value[key])}`).join(",")}}`;
  }
  return JSON.stringify(value);
}

function secureEquals(left, right) {
  const leftBuffer = Buffer.from(String(left));
  const rightBuffer = Buffer.from(String(right));
  return leftBuffer.length === rightBuffer.length && timingSafeEqual(leftBuffer, rightBuffer);
}

const TLP_LEVELS = new Set([
  "TLP:CLEAR",
  "TLP:GREEN",
  "TLP:AMBER",
  "TLP:AMBER+STRICT",
  "TLP:RED",
]);

const PRIVACY_RULES = [
  ["CREDENTIAL", /\bBearer\s+[A-Za-z0-9._~+/=-]+|\bsk-[A-Za-z0-9_-]{8,}\b|\beyJ[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]+){0,2}\b/gi],
  ["CREDENTIAL", /\b\d{4}\s?\d{4}\s?\d{4}\b|\b[A-Z]{5}\d{4}[A-Z]\b/gi],
  ["EMAIL", /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi],
  ["DEVICE_ID", /\b(?:IMSI|IMEI|subscriber(?:\s*id)?|device(?:\s*id)?)\s*[:=#-]?\s*\d{14,16}\b/gi],
  ["DEVICE_ID", /\b\d{15}\b/g],
  ["INTERNAL_IP", /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b/g],
  ["INTERNAL_HOST", /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:internal|local|corp|lan)\b/gi],
  ["PHONE", /(?<![A-Za-z0-9])\+?\d(?:[\s()-]*\d){9,14}(?![A-Za-z0-9])/g],
];

function createPrivacyAccumulator() {
  return { counts: new Map() };
}

function redactText(value, privacy) {
  let redacted = value;
  for (const [category, pattern] of PRIVACY_RULES) {
    const matcher = new RegExp(pattern.source, pattern.flags);
    redacted = redacted.replace(matcher, (match) => {
      if (category === "INTERNAL_IP" &&
        match.split(".").some((octet) => Number(octet) > 255)) return match;
      privacy.counts.set(category, (privacy.counts.get(category) ?? 0) + 1);
      return category === "INTERNAL_IP" || category === "INTERNAL_HOST"
        ? `[${category}]`
        : `[REDACTED_${category}]`;
    });
  }
  return redacted;
}

function redactValue(value, privacy) {
  if (typeof value === "string") return redactText(value, privacy);
  if (Array.isArray(value)) return value.map((item) => redactValue(item, privacy));
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [
      key,
      redactValue(item, privacy),
    ]));
  }
  return value;
}

function privacySummary(privacy) {
  const findings = [...privacy.counts.entries()]
    .map(([type, count]) => ({ type, count }));
  return {
    passed: true,
    redactionCount: findings.reduce((total, finding) => total + finding.count, 0),
    findings,
  };
}

function alertForRole(alert, role) {
  const result = structuredClone(alert);
  if (role !== "admin") delete result.privateVault;
  return result;
}

function normalizeOperatorId(value) {
  if (typeof value !== "string") return null;
  const normalized = value.trim().toLowerCase();
  const operatorMatch = /^operator[_-]([a-z0-9][a-z0-9-]*)$/.exec(normalized);
  const operatorId = operatorMatch ? `op-${operatorMatch[1]}` : normalized;
  const safeId = operatorId.replace(/[^a-z0-9-]+/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-|-$/g, "")
    .slice(0, 64);
  return safeId || null;
}

function requesterOperatorIdForJwt(claims, user) {
  const role = claims?.role;
  const claimedId = normalizeOperatorId(user?.operatorId) ??
    normalizeOperatorId(claims?.operatorId) ??
    normalizeOperatorId(user?.username) ??
    normalizeOperatorId(claims?.username);
  if (claimedId) return claimedId;
  if (role === "admin") return "hub-admin";
  return normalizeOperatorId(claims?.sub) ?? "op-a";
}

function stripPrivateStixFields(value) {
  if (Array.isArray(value)) return value.map(stripPrivateStixFields);
  if (!value || typeof value !== "object") return value;
  return Object.fromEntries(Object.entries(value)
    .filter(([key]) => !/^privateVault$/i.test(key) &&
      !/^raw(?:Evidence|Target|Remediation)/i.test(key) &&
      !/^originOperatorId$/i.test(key))
    .map(([key, item]) => [key, stripPrivateStixFields(item)]));
}

function evidenceDigest({ alertId, actionType, rawEvidenceRef, submittedBy, submittedAt }) {
  return createHash("sha256").update(stableStringify({
    alertId,
    actionType,
    rawEvidenceRef,
    submittedBy,
    submittedAt: new Date(submittedAt).toISOString(),
  })).digest("hex");
}

function playbookSigningSecret() {
  return process.env.PLAYBOOK_SIGNING_SECRET || process.env.JWT_SECRET || "fti-dev-signing-key";
}

function mitigationSignatureInput(courseOfAction) {
  return {
    name: courseOfAction.name,
    description: courseOfAction.description,
    x_fti_playbook: courseOfAction.x_fti_playbook,
    x_fti_openc2: courseOfAction.x_fti_openc2 ?? null,
    evidenceHash: courseOfAction.x_fti_verification?.evidenceHash,
    tlpLevel: courseOfAction.x_fti_verification?.tlpLevel,
  };
}

function getSocUsers() {
  const configuredUsers = process.env.SOC_USERS;
  if (configuredUsers) {
    const users = JSON.parse(configuredUsers);
    if (!users || typeof users !== "object" || Array.isArray(users)) return null;
    return Object.fromEntries(Object.entries(users)
      .filter(([, user]) =>
        user && typeof user.password === "string" && ["admin", "analyst"].includes(user.role))
      .map(([username, user]) => [username, {
        password: user.password,
        role: user.role,
        ...(typeof user.operatorId === "string" ? { operatorId: normalizeOperatorId(user.operatorId) } : {}),
      }]));
  }
  if (!process.env.DEMO_LOGIN_PASSWORD) return null;
  return {
    admin: { password: process.env.DEMO_LOGIN_PASSWORD, role: "admin" },
    analyst: { password: process.env.DEMO_LOGIN_PASSWORD, role: "analyst" },
  };
}

function configuredOperatorKeys() {
  const rawKeys = process.env.OPERATOR_API_KEYS;
  let keys = {};
  if (rawKeys) {
    keys = JSON.parse(rawKeys);
    if (!keys || typeof keys !== "object" || Array.isArray(keys)) return null;
  }
  const operatorEntries = Object.entries(keys).filter(([operator, key]) =>
    /^(?:operator[_-][a-z0-9][a-z0-9-]*|op-[a-z0-9][a-z0-9-]*)$/i.test(operator) &&
    typeof key === "string" && key.length > 0);
  const legacyKey = process.env.OPERATOR_API_KEY;
  if (typeof legacyKey === "string" && legacyKey.length > 0 &&
    !operatorEntries.some(([operator]) => normalizeOperatorId(operator) === "op-a")) {
    operatorEntries.push(["operator_a", legacyKey]);
  }
  return operatorEntries.length ? operatorEntries : null;
}

function authenticateFeedConsumer(request, response, next) {
  const suppliedKey = request.get("x-operator-key");
  if (typeof suppliedKey === "string" && suppliedKey.length > 0) {
    try {
      const keys = configuredOperatorKeys();
      const matchedOperator = keys?.find(([, key]) => secureEquals(suppliedKey, key))?.[0];
      if (matchedOperator) {
        request.requesterOperatorId = normalizeOperatorId(matchedOperator) ?? "op-a";
        request.authMethod = "operator_key";
        request.requesterRole = "operator";
        next();
        return;
      }
    } catch {
      logDetection("warn", "operator_key_registry_unavailable");
    }
  }

  const secret = process.env.JWT_SECRET;
  const match = /^Bearer ([^\s]+)$/.exec(request.get("authorization") ?? "");
  if (secret && match) {
    try {
      const claims = jwt.verify(match[1], secret, {
        algorithms: ["HS256"],
        issuer: "federated-telecom-api",
        audience: "soc",
      });
      if (["admin", "analyst"].includes(claims.role)) {
        request.auth = claims;
        request.requesterOperatorId = requesterOperatorIdForJwt(claims, request.user);
        request.authMethod = "jwt";
        request.requesterRole = claims.role;
        next();
        return;
      }
    } catch {
      // Feed authentication below returns the same response for every invalid credential.
    }
  }
  sendTaxiiJson(response, 401, { error: "Valid feed authentication is required." });
}

const TAXII_CONTENT_TYPE = "application/taxii+json;version=2.1";

function sendTaxiiJson(response, status, body) {
  response.status(status);
  response.setHeader("Content-Type", TAXII_CONTENT_TYPE);
  response.end(JSON.stringify(body));
}

const TAXII_COLLECTIONS = [
  {
    id: "mitigations",
    title: "Verified mitigations",
    description: "Verified course-of-action playbooks and linked mitigates relationships.",
  },
  {
    id: "indicators",
    title: "Sanitized indicators",
    description: "Sanitized STIX 2.1 threat indicators.",
  },
  {
    id: "all",
    title: "All shared intelligence",
    description: "Combined sanitized indicators, mitigation playbooks, and relationships.",
  },
].map((collection) => ({
  ...collection,
  can_read: true,
  can_write: false,
  media_types: ["application/stix+json;version=2.1"],
}));

const TLP_RANK = new Map([
  ["TLP:CLEAR", 0],
  ["TLP:GREEN", 1],
  ["TLP:AMBER", 2],
  ["TLP:AMBER+STRICT", 3],
  ["TLP:RED", 4],
]);

function stixTlpLevel(object) {
  return object?.labels?.find((label) => TLP_RANK.has(label)) ?? "TLP:GREEN";
}

function stixTimestamp(object) {
  const timestamps = [object?.created, object?.modified]
    .map((value) => Date.parse(value))
    .filter(Number.isFinite);
  return timestamps.length ? new Date(Math.max(...timestamps)).toISOString() : "1970-01-01T00:00:00.000Z";
}

function isIsoTimestamp(value) {
  return typeof value === "string" &&
    /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/i.test(value) &&
    Number.isFinite(Date.parse(value));
}

function taxiiVisibility(objects, requesterOperatorId) {
  const byId = new Map(objects.filter((object) => object?.id).map((object) => [object.id, object]));
  const linkedActions = new Map();
  for (const relationship of objects.filter((object) => object.type === "relationship")) {
    const action = byId.get(relationship.source_ref);
    if (action?.type !== "course-of-action") continue;
    const linked = linkedActions.get(relationship.target_ref) ?? [];
    linked.push(action);
    linkedActions.set(relationship.target_ref, linked);
  }

  const ownSources = (object) => [{
    origin: normalizeOperatorId(object.originOperatorId) ?? "hub-admin",
    level: stixTlpLevel(object),
  }];
  const baseSources = (object) => {
    const sources = ownSources(object);
    if (object.type === "indicator") {
      for (const action of linkedActions.get(object.id) ?? []) {
        sources.push(...ownSources(action));
      }
    }
    return sources;
  };
  const blocked = new Set();
  for (const object of objects.filter((entry) => entry.type !== "relationship")) {
    const sources = baseSources(object);
    if (sources.some(({ origin, level }) =>
      level === "TLP:RED" || (TLP_RANK.get(level) > TLP_RANK.get("TLP:GREEN") &&
        origin !== requesterOperatorId))) {
      blocked.add(object.id);
    }
  }
  for (const relationship of objects.filter((entry) => entry.type === "relationship")) {
    const source = byId.get(relationship.source_ref);
    const target = byId.get(relationship.target_ref);
    const sources = ownSources(relationship);
    if (source) sources.push(...baseSources(source));
    if (target) sources.push(...baseSources(target));
    if (sources.some(({ origin, level }) =>
      level === "TLP:RED" || (TLP_RANK.get(level) > TLP_RANK.get("TLP:GREEN") &&
        origin !== requesterOperatorId)) ||
      blocked.has(relationship.source_ref) || blocked.has(relationship.target_ref)) {
      blocked.add(relationship.id);
    }
  }
  return blocked;
}

function makeStixIndicator({ sourceIp, threatType, target, createdAt }) {
  const escapedThreatType = threatType.replace(/'/g, "\\'");
  const escapedTarget = target.replace(/'/g, "\\'");
  const addressType = isIP(sourceIp) === 6 ? "ipv6-addr" : "ipv4-addr";
  return {
    type: "indicator",
    spec_version: "2.1",
    id: `indicator--${randomUUID()}`,
    created: createdAt.toISOString(),
    modified: createdAt.toISOString(),
    name: `${threatType} indicator`,
    description: `${threatType} activity targeting ${escapedTarget}`,
    pattern: `[${addressType}:value = '${sourceIp}']`,
    pattern_type: "stix",
    valid_from: createdAt.toISOString(),
    valid_until: new Date(createdAt.getTime() + 30 * 24 * 60 * 60 * 1000).toISOString(),
    confidence: 75,
    labels: [escapedThreatType],
  };
}

function isPublicAttackerIPv4(sourceIp) {
  if (isIP(sourceIp) !== 4) return false;
  const [first, second] = sourceIp.split(".").map(Number);
  return !(first === 10 || (first === 172 && second >= 16 && second <= 31) ||
    (first === 192 && second === 168) || first === 127 || first === 0 ||
    (first === 169 && second === 254) || first >= 224);
}

function isAllowedSourceIPv4(sourceIp) {
  if (
    typeof sourceIp !== "string" ||
    !/^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(sourceIp) ||
    isIP(sourceIp) !== 4 ||
    sourceIp.split(".").some((octet) => Number(octet) > 255)
  ) {
    return false;
  }
  return isPublicAttackerIPv4(sourceIp);
}

function makeStixMitigation(alert) {
  const createdAt = new Date();
  const timestamp = createdAt.toISOString();
  const resolution = alert.resolution;
  const sharedProof = alert.sharedProof;
  const tlpLevel = sharedProof?.tlpLevel ?? "TLP:GREEN";
  const originLabel = sharedProof?.originLabel ?? "Verified Peer Operator";
  const x_fti_playbook = {
    type: "playbook",
    spec_version: "cacao-2.0",
    id: `playbook--${randomUUID()}`,
    name: "Telecom Threat Mitigation Workflow",
    description: "A manual, parameterized workflow for containing and verifying a telecom threat.",
    manual_playbook: true,
    created: timestamp,
    modified: timestamp,
    playbook_types: ["mitigation"],
    workflow_start: "start",
    workflow: {
      start: { type: "start", on_completion: "contain" },
      contain: {
        type: "action",
        name: "Contain",
        description: "Apply a manual containment policy for ${SOURCE_IP} at ${EDGE_GATEWAY}.",
        on_completion: "mitigate",
      },
      mitigate: {
        type: "action",
        name: "Mitigate",
        description: "Apply the approved mitigation for ${SOURCE_IP} at ${EDGE_GATEWAY}.",
        on_completion: "verify",
      },
      verify: {
        type: "action",
        name: "Verify",
        description: "Manually confirm the mitigation outcome using locally held evidence.",
        on_completion: "rollback",
      },
      rollback: {
        type: "action",
        name: "Rollback",
        description: "Manually roll back the mitigation if verification fails.",
        on_completion: "end",
      },
      end: { type: "end" },
    },
  };
  const sourceIp = alert.source_ip;
  const canDenySource = isPublicAttackerIPv4(sourceIp);
  const x_fti_openc2 = canDenySource ? {
    action: "deny",
    target: { ipv4_net: [`${sourceIp}/32`] },
    actuator: { slpf: {} },
    args: { response_requested: "ack" },
    command_id: randomUUID(),
  } : null;
  const courseOfAction = {
    type: "course-of-action",
    spec_version: "2.1",
    id: `course-of-action--${randomUUID()}`,
    created: timestamp,
    modified: timestamp,
    name: `Verified ${alert.threat_type} mitigation`,
    description: [
      `Action type: ${resolution.actionType}`,
      `Remediation steps: ${resolution.remediationSteps}`,
      ...(canDenySource
        ? [`Firewall rule: ${resolution.firewallRule ?? "Not provided"}`]
        : []),
    ].join("\n"),
    labels: [tlpLevel, "verified-mitigation"],
    x_fti_playbook,
    ...(x_fti_openc2 ? { x_fti_openc2 } : {}),
  };
  const signedAt = timestamp;
  const signature = createHmac("sha256", playbookSigningSecret())
    .update(stableStringify({
      name: courseOfAction.name,
      description: courseOfAction.description,
      x_fti_playbook,
      x_fti_openc2,
      evidenceHash: sharedProof?.evidenceHash,
      tlpLevel,
    }))
    .digest("hex");
  courseOfAction.x_fti_verification = {
    evidenceHash: sharedProof?.evidenceHash ?? "",
    hashAlgorithm: "sha256",
    tlpLevel,
    originLabel,
    privacyGatePassed: true,
    signatureAlgorithm: "HMAC-SHA256",
    signature,
    signedAt,
  };
  const relationship = alert.stix_indicator_id
    ? {
        type: "relationship",
        spec_version: "2.1",
        id: `relationship--${randomUUID()}`,
        created: timestamp,
        modified: timestamp,
        relationship_type: "mitigates",
        source_ref: courseOfAction.id,
        target_ref: alert.stix_indicator_id,
      }
    : null;
  return { courseOfAction, relationship };
}

function analyzeRisk(input) {
  const threatType = input.threat_type.trim().toLowerCase();
  const weights = {
    ddos: 82,
    malware: 88,
    phishing: 76,
    exploit: 90,
    "brute-force": 72,
    brute_force: 72,
    scanning: 48,
    suspicious: 55,
  };
  const digest = createHash("sha256").update(stableStringify(input)).digest();
  return Math.min(100, (weights[threatType] ?? 50) + digest[0] % 11);
}

function createOperators(summary) {
  const operators = new Map();
  for (const group of summary.groups) {
    const current = operators.get(group.operator) ?? {
      operator: group.operator,
      event_count: 0,
      attack_types: new Set(),
    };
    current.event_count += group.event_count;
    current.attack_types.add(group.attack_type);
    operators.set(group.operator, current);
  }
  return [...operators.values()].map((operator) => ({
    ...operator,
    attack_types: [...operator.attack_types].sort(),
  }));
}

export function createApp({ artifacts, mongoStore, inference = runInference }) {
  const app = express();
  app.disable("x-powered-by");
  app.use(helmet());
  app.use("/taxii2", (_request, response, next) => {
    response.setHeader("Content-Type", TAXII_CONTENT_TYPE);
    next();
  });
  app.use(rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 100,
    standardHeaders: "draft-8",
    legacyHeaders: false,
    handler: (_request, response) => response.status(429).json({ error: "Too many requests." }),
  }));
  const configuredOrigins = process.env.FRONTEND_URL
    ?.split(",")
    .map((origin) => {
      try {
        return new URL(origin.trim()).origin;
      } catch {
        return null;
      }
    })
    .filter(Boolean);
  app.use(cors({
    exposedHeaders: ["X-TAXII-Date-Added-First", "X-TAXII-Date-Added-Last"],
    origin(origin, callback) {
      if (!origin) return callback(null, true);
      if (configuredOrigins?.length) {
        try {
          return callback(null, configuredOrigins.includes(new URL(origin).origin));
        } catch {
          return callback(null, false);
        }
      }
      return callback(null, /^https?:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?$/.test(origin));
    },
  }));
  app.use(express.json({ limit: "100kb", strict: true }));
  const uploadLimit = process.env.DETECTION_MAX_BYTES ?? "5mb";
  app.use("/api/detection", express.raw({
    type: ["text/csv", "application/csv", "application/octet-stream"],
    limit: uploadLimit,
  }));

  async function recordFetchAudit(request, entry) {
    if (typeof mongoStore.createFetchAuditLog !== "function") {
      throw new Error("Fetch access audit is unavailable.");
    }
    try {
      await mongoStore.createFetchAuditLog({
        timestamp: new Date().toISOString(),
        channel: entry.channel,
        endpoint: entry.endpoint ?? request.path,
        requesterOperatorId: request.requesterOperatorId,
        authMethod: request.authMethod ?? "jwt",
        requesterRole: request.requesterRole ?? request.auth?.role,
        collectionId: entry.collectionId ?? null,
        filters: entry.filters ?? { added_after: null, matchType: null, limit: null },
        returnedCount: entry.returnedCount ?? 0,
        blockedCount: entry.blockedCount ?? 0,
        returnedIds: entry.returnedIds ?? [],
        retentionPolicy: "dpdp-1yr-log-retention",
      });
    } catch {
      logDetection("error", "fetch_access_audit_write_failed", { channel: entry.channel });
      throw new Error("Fetch access audit is temporarily unavailable.");
    }
  }

  app.get("/api/health", (_request, response) => {
    response.json({ status: "ok", service: "federated-telecom-backend" });
  });

  app.post("/api/auth/login", (request, response) => {
    const secret = process.env.JWT_SECRET;
    let users;
    try {
      users = getSocUsers();
    } catch {
      response.status(503).json({ error: "Authentication is not configured." });
      return;
    }
    if (!secret || !users) {
      response.status(503).json({ error: "Authentication is not configured." });
      return;
    }
    const { username, password } = request.body ?? {};
    const account = typeof username === "string" ? users[username] : null;
    if (!account || typeof password !== "string" || !secureEquals(password, account.password)) {
      response.status(401).json({ error: "Invalid username or password." });
      return;
    }
    const token = jwt.sign(
      {
        role: account.role,
        ...(account.operatorId ? { operatorId: account.operatorId } : {}),
      },
      secret,
      {
        algorithm: "HS256",
        subject: username,
        issuer: "federated-telecom-api",
        audience: "soc",
        expiresIn: "1h",
      },
    );
    response.json({ token, token_type: "Bearer", expires_in: 3600, role: account.role });
  });

  app.post("/api/operator/report", async (request, response) => {
    let operatorKeys;
    try {
      operatorKeys = configuredOperatorKeys();
    } catch {
      response.status(503).json({ error: "Operator authentication is not configured." });
      return;
    }
    const suppliedKey = request.get("x-operator-key");
    const matchedOperator = typeof suppliedKey === "string"
      ? operatorKeys?.find(([, key]) => secureEquals(suppliedKey, key))?.[0]
      : null;
    if (!matchedOperator) {
      response.status(operatorKeys ? 401 : 503).json({
        error: operatorKeys ? "Invalid operator key." : "Operator authentication is not configured.",
      });
      return;
    }
    request.requesterOperatorId = normalizeOperatorId(matchedOperator) ?? "op-a";
    request.authMethod = "operator_key";
    request.requesterRole = "operator";
    if (!request.body || typeof request.body !== "object" || Array.isArray(request.body)) {
      response.status(400).json({ error: "A JSON report object is required." });
      return;
    }
    if (!mongoStore.createOperatorReport) {
      response.status(503).json({ error: "Operator reports are temporarily unavailable." });
      return;
    }
    try {
      const report = await mongoStore.createOperatorReport({
        operator: matchedOperator,
        report: request.body,
        received_at: new Date(),
      });
      response.status(201).json({ report });
    } catch (error) {
      logDetection("error", "operator_report_persistence_failed", {
        error: error instanceof Error ? error.message : String(error),
      });
      response.status(503).json({ error: "Operator reports are temporarily unavailable." });
    }
  });

  app.use("/api", (request, response, next) => {
    const secret = process.env.JWT_SECRET;
    if (!secret) {
      response.status(503).json({ error: "Authentication is not configured." });
      return;
    }
    const authorization = request.get("authorization") ?? "";
    const match = /^Bearer ([^\s]+)$/.exec(authorization);
    if (!match) {
      response.status(401).json({ error: "A valid Bearer token is required." });
      return;
    }
    try {
      request.auth = jwt.verify(match[1], secret, {
        algorithms: ["HS256"],
        issuer: "federated-telecom-api",
        audience: "soc",
      });
      if (!["admin", "analyst"].includes(request.auth.role)) {
        response.status(403).json({ error: "Insufficient role." });
        return;
      }
      request.requesterOperatorId = requesterOperatorIdForJwt(request.auth, request.user);
      request.authMethod = "jwt";
      request.requesterRole = request.auth.role;
      next();
    } catch {
      response.status(401).json({ error: "Invalid or expired Bearer token." });
    }
  });

  app.use("/taxii2", authenticateFeedConsumer);

  app.get(["/taxii2", "/taxii2/"], (_request, response) => {
    sendTaxiiJson(response, 200, {
      title: "Federated Telecom Threat Intelligence TAXII API",
      description: "Read-only TAXII 2.1 access to privacy-preserving threat intelligence.",
      default: "/taxii2/fti/",
      api_roots: ["/taxii2/fti/"],
    });
  });

  app.get("/taxii2/fti/", (_request, response) => {
    sendTaxiiJson(response, 200, {
      title: "Federated Telecom Threat Intelligence API Root",
      description: "Read-only STIX 2.1 collections for authorized operators.",
      versions: [TAXII_CONTENT_TYPE],
      max_content_length: 10485760,
    });
  });

  app.get("/taxii2/fti/collections/", (_request, response) => {
    sendTaxiiJson(response, 200, { collections: TAXII_COLLECTIONS });
  });

  app.get("/taxii2/fti/collections/:id/objects/", async (request, response) => {
    const collectionId = request.params.id;
    const queryMatch = request.query["match[type]"] ?? request.query.match?.type;
    const addedAfter = request.query.added_after;
    const rawLimit = request.query.limit;
    const rawNext = request.query.next;
    const requestedTypes = typeof queryMatch === "string"
      ? queryMatch.split(",").map((type) => type.trim())
      : [];
    const validMatchType = requestedTypes.length > 0 &&
      requestedTypes.every((type) => ["indicator", "course-of-action", "relationship"].includes(type));
    const matchType = validMatchType ? requestedTypes.join(",") : null;
    const parsedLimit = rawLimit === undefined ? 50 :
      typeof rawLimit === "string" && /^\d+$/.test(rawLimit) ? Number(rawLimit) : null;
    const filters = {
      added_after: isIsoTimestamp(addedAfter) ? addedAfter : null,
      matchType,
      limit: parsedLimit !== null && parsedLimit >= 1 && parsedLimit <= 100 ? parsedLimit : null,
    };
    let auditAttempted = false;
    const auditTaxii = (returnedCount, blockedCount, returnedIds = []) => {
      auditAttempted = true;
      return recordFetchAudit(request, {
        channel: "taxii2",
        endpoint: "/taxii2/fti/collections/:id/objects/",
        collectionId: TAXII_COLLECTIONS.some((collection) => collection.id === collectionId)
          ? collectionId
          : null,
        filters,
        returnedCount,
        blockedCount,
        returnedIds,
      });
    };

    try {
      if (!TAXII_COLLECTIONS.some((collection) => collection.id === collectionId)) {
        await auditTaxii(0, 0);
        sendTaxiiJson(response, 404, { error: "TAXII collection not found." });
        return;
      }
      if (
        rawLimit !== undefined && (parsedLimit === null || parsedLimit < 1 || parsedLimit > 100) ||
        rawNext !== undefined && (typeof rawNext !== "string" || !/^\d+$/.test(rawNext) ||
          !Number.isSafeInteger(Number(rawNext))) ||
        addedAfter !== undefined && !isIsoTimestamp(addedAfter) ||
        queryMatch !== undefined && (typeof queryMatch !== "string" ||
          !queryMatch.trim() || !validMatchType)
      ) {
        await auditTaxii(0, 0);
        sendTaxiiJson(response, 400, {
          error: "added_after must be an ISO-8601 timestamp, match[type] a comma-separated type list, limit 1-100, and next a non-negative offset.",
        });
        return;
      }
      if (!mongoStore.listStixIndicators) {
        await auditTaxii(0, 0);
        sendTaxiiJson(response, 503, { error: "TAXII objects are temporarily unavailable." });
        return;
      }

      const allObjects = await mongoStore.listStixIndicators();
      const blocked = taxiiVisibility(allObjects, request.requesterOperatorId);
      const collectionTypes = collectionId === "mitigations"
        ? new Set(["course-of-action", "relationship"])
        : collectionId === "indicators"
          ? new Set(["indicator"])
          : new Set(["indicator", "course-of-action", "relationship"]);
      const matchedTypes = matchType
        ? new Set(matchType.split(","))
        : null;
      const afterMillis = addedAfter === undefined ? null : Date.parse(addedAfter);
      const candidates = allObjects.filter((object) =>
        collectionTypes.has(object.type) &&
        (!matchedTypes || matchedTypes.has(object.type)) &&
        (afterMillis === null || Date.parse(stixTimestamp(object)) > afterMillis));
      const visible = candidates
        .filter((object) => !blocked.has(object.id))
        .sort((left, right) =>
          stixTimestamp(left).localeCompare(stixTimestamp(right)) ||
          String(left.id).localeCompare(String(right.id)));
      const blockedCount = candidates.length - visible.length;
      const limit = parsedLimit ?? 50;
      const offset = rawNext === undefined ? 0 : Number(rawNext);
      const page = visible.slice(offset, offset + limit);
      const more = offset + page.length < visible.length;
      if (page.length) {
        response.setHeader("X-TAXII-Date-Added-First", stixTimestamp(page[0]));
        response.setHeader("X-TAXII-Date-Added-Last", stixTimestamp(page[page.length - 1]));
      }
      const sharedObjects = page.map(stripPrivateStixFields);
      await auditTaxii(sharedObjects.length, blockedCount, sharedObjects.map((object) => object.id));
      sendTaxiiJson(response, 200, {
        more,
        ...(more ? { next: String(offset + page.length) } : {}),
        objects: sharedObjects,
      });
    } catch (error) {
      if (!auditAttempted) {
        try {
          await auditTaxii(0, 0);
        } catch {
          // The response remains unavailable when either the feed or its audit store fails.
        }
      }
      logDetection("error", "taxii_objects_fetch_failed", { collectionId });
      sendTaxiiJson(response, 503, { error: "TAXII objects are temporarily unavailable." });
    }
  });

  app.use("/taxii2", (_request, response) => {
    sendTaxiiJson(response, 404, { error: "TAXII endpoint not found." });
  });

  app.get("/api/system/status", (_request, response) => {
    response.json({
      status: "ok",
      data_source: "local_processed_artifacts",
      simulated_detection_events: true,
      federated: {
        experiments: ["iid", "non_iid"],
        rounds: artifacts.federated.iid.configuration.rounds,
        clients: artifacts.federated.iid.configuration.clients,
      },
      threat_event_count: artifacts.summary.event_count,
      bounded_threat_records: artifacts.boundedEvents.length,
      mongodb: mongoStore.status(),
    });
  });

  app.get("/api/operators", (_request, response) => {
    response.json({ operators: artifacts.operators ?? createOperators(artifacts.summary) });
  });

  app.get("/api/federated", (_request, response) => {
    response.json({
      iid: artifacts.federated.iid,
      non_iid: artifacts.federated.non_iid,
    });
  });

  app.get("/api/centralized", (_request, response) => {
    response.json(artifacts.centralized);
  });

  app.get("/api/experiments", (_request, response) => {
    response.json({
      centralized: artifacts.centralized,
      federated: {
        iid: artifacts.federated.iid,
        non_iid: artifacts.federated.non_iid,
      },
    });
  });

  app.get("/api/threats/summary", (_request, response) => {
    response.json(artifacts.summary);
  });

  app.post("/api/threats/analyze", async (request, response) => {
    const { source_ip: sourceIp, target, threat_type: threatType, payload } = request.body ?? {};
    if (!isAllowedSourceIPv4(sourceIp)) {
      response.status(400).json({
        error: "source_ip must be a valid public IPv4 address; phone-formatted input and RFC-1918 or loopback addresses are not allowed.",
      });
      return;
    }
    if (
      typeof target !== "string" || !target.trim() || target.length > 2048 ||
      typeof threatType !== "string" || !threatType.trim() || threatType.length > 100 ||
      !Object.hasOwn(request.body ?? {}, "payload") ||
      Buffer.byteLength(JSON.stringify(payload) ?? "") > 80 * 1024
    ) {
      response.status(400).json({
        error: "source_ip, target, threat_type, and a bounded JSON payload are required.",
      });
      return;
    }
    if (!mongoStore.createAlert || !mongoStore.createStixIndicator) {
      response.status(503).json({ error: "Threat analysis persistence is temporarily unavailable." });
      return;
    }

    const createdAt = new Date();
    const riskScore = analyzeRisk({ source_ip: sourceIp, target, threat_type: threatType, payload });
    const privacy = createPrivacyAccumulator();
    const safeTarget = redactText(target.trim(), privacy);
    const safePayload = redactValue(payload, privacy);
    const alert = {
      alert_id: randomUUID(),
      source_ip: sourceIp,
      target: safeTarget,
      threat_type: threatType.trim(),
      payload: safePayload,
      risk_score: riskScore,
      severity: riskScore >= 90 ? "critical" : riskScore >= 70 ? "high" : riskScore >= 40 ? "medium" : "low",
      status: "new",
      created_at: createdAt,
      updated_at: createdAt,
      privateVault: {
        rawEvidenceRef: null,
        rawTarget: target.trim(),
        rawRemediationSteps: null,
        submittedByOperator: null,
        submittedBy: null,
        originOperatorId: request.requesterOperatorId,
      },
    };
    const indicator = makeStixIndicator({
      sourceIp,
      threatType: threatType.trim(),
      target: safeTarget,
      createdAt,
    });
    alert.stix_indicator_id = indicator.id;
    const secret = process.env.JWT_SECRET;
    const signature = {
      algorithm: "HMAC-SHA-256",
      value: createHmac("sha256", secret).update(stableStringify(indicator)).digest("base64url"),
    };

    try {
      const savedAlert = await mongoStore.createAlert(alert);
      await mongoStore.createStixIndicator(indicator, signature, request.requesterOperatorId);
      response.status(201).json({
        alert: alertForRole(savedAlert ?? alert, request.auth.role),
        stix_indicator: indicator,
        signature,
        privacyCheck: privacySummary(privacy),
      });
    } catch (error) {
      logDetection("error", "threat_analysis_persistence_failed", {
        error: error instanceof Error ? error.message : String(error),
      });
      response.status(503).json({ error: "Threat analysis could not be persisted." });
    }
  });

  app.get("/api/alerts", async (request, response) => {
    if (!mongoStore.listAlerts) {
      response.status(503).json({ error: "Alerts are temporarily unavailable." });
      return;
    }
    try {
      const alerts = await mongoStore.listAlerts();
      response.json({ alerts: alerts.map((alert) => alertForRole(alert, request.auth.role)) });
    } catch (error) {
      logDetection("error", "alert_list_failed", {
        error: error instanceof Error ? error.message : String(error),
      });
      response.status(503).json({ error: "Alerts are temporarily unavailable." });
    }
  });

  app.get("/api/audit/fetches", async (request, response) => {
    const rawLimit = request.query.limit;
    if (rawLimit !== undefined && (typeof rawLimit !== "string" || !/^\d+$/.test(rawLimit) ||
      Number(rawLimit) < 1)) {
      response.status(400).json({ error: "limit must be a positive integer." });
      return;
    }
    const limit = Math.min(Number(rawLimit ?? 50), 200);
    if (!mongoStore.listFetchAuditLogs) {
      response.status(503).json({ error: "Fetch audit records are temporarily unavailable." });
      return;
    }
    try {
      const records = await mongoStore.listFetchAuditLogs({
        limit,
        requesterOperatorId: request.requesterOperatorId,
        requesterRole: request.auth.role,
      });
      response.json({
        fetches: records.map((record) => ({
          id: record.id,
          timestamp: record.timestamp,
          channel: record.channel,
          endpoint: record.endpoint,
          requesterOperatorId: record.requesterOperatorId,
          authMethod: record.authMethod,
          requesterRole: record.requesterRole,
          collectionId: record.collectionId ?? null,
          filters: {
            added_after: record.filters?.added_after ?? null,
            matchType: record.filters?.matchType ?? null,
            limit: record.filters?.limit ?? null,
          },
          returnedCount: record.returnedCount,
          blockedCount: record.blockedCount,
          returnedIds: Array.isArray(record.returnedIds) ? record.returnedIds.slice(0, 50) : [],
          retentionPolicy: record.retentionPolicy,
        })),
      });
    } catch {
      response.status(503).json({ error: "Fetch audit records are temporarily unavailable." });
    }
  });

  app.post("/api/alerts/:id/triage", async (request, response) => {
    const { status, note } = request.body ?? {};
    const submitsResolution = status === "pending_verification" || status === "resolved";
    if (!["acknowledged", "pending_verification", "resolved", "false_positive"].includes(status)) {
      response.status(400).json({
        error: "status must be acknowledged, pending_verification, resolved, or false_positive.",
      });
      return;
    }
    if (note !== undefined && (typeof note !== "string" || note.length > 1000)) {
      response.status(400).json({ error: "note must be a string of at most 1000 characters." });
      return;
    }
    const privacy = createPrivacyAccumulator();
    const safeNote = typeof note === "string" ? redactText(note, privacy) : note;
    const submittedResolution = request.body?.resolution ?? request.body;
    if (submitsResolution && (
      !submittedResolution ||
      typeof submittedResolution !== "object" ||
      Array.isArray(submittedResolution) ||
      !["actionType", "remediationSteps", "evidenceRef"].every((field) =>
        typeof submittedResolution[field] === "string" && submittedResolution[field].trim()) ||
      submittedResolution.actionType.length > 100 ||
      submittedResolution.remediationSteps.length > 5000 ||
      submittedResolution.evidenceRef.length > 500
    )) {
      response.status(400).json({
        error: "actionType, remediationSteps, and evidenceRef are required for resolution proof.",
      });
      return;
    }
    if (!mongoStore.triageAlert || (submitsResolution && !mongoStore.getAlert)) {
      response.status(503).json({ error: "Alert triage is temporarily unavailable." });
      return;
    }
    try {
      let currentAlert;
      let resolution;
      let privateVault;
      let sharedProof;
      let effectiveStatus = status;
      if (submitsResolution) {
        currentAlert = await mongoStore.getAlert(request.params.id);
        if (!currentAlert) {
          response.status(404).json({ error: "Alert not found." });
          return;
        }
        if (request.auth.role === "analyst") effectiveStatus = "pending_verification";
        const submittedAt = new Date();
        const verifiedDirectly = effectiveStatus === "resolved";
        const rawActionType = submittedResolution.actionType.trim();
        const rawRemediationSteps = submittedResolution.remediationSteps.trim();
        const rawEvidenceRef = submittedResolution.evidenceRef.trim();
        const actionType = redactText(rawActionType, privacy);
        const remediationSteps = redactText(rawRemediationSteps, privacy);
        const requestedTlp = submittedResolution.tlpLevel ?? "TLP:GREEN";
        if (!TLP_LEVELS.has(requestedTlp)) {
          response.status(400).json({ error: "tlpLevel must be a valid TLP 2.0 level." });
          return;
        }
        if (submittedResolution.shareAnonymized !== undefined &&
          typeof submittedResolution.shareAnonymized !== "boolean") {
          response.status(400).json({ error: "shareAnonymized must be a boolean." });
          return;
        }
        const shareAnonymized = submittedResolution.shareAnonymized !== false;
        const evidenceHash = evidenceDigest({
          alertId: currentAlert.alert_id,
          actionType: rawActionType,
          rawEvidenceRef,
          submittedBy: request.auth.sub,
          submittedAt,
        });
        const safeEvidenceRef = redactText(rawEvidenceRef, privacy);
        privateVault = {
          rawEvidenceRef,
          rawTarget: currentAlert.privateVault?.rawTarget ?? currentAlert.target,
          rawRemediationSteps,
          submittedByOperator: request.requesterOperatorId,
          submittedBy: request.auth.sub,
          originOperatorId: request.requesterOperatorId,
        };
        sharedProof = {
          evidenceHash,
          hashAlgorithm: "sha256",
          tlpLevel: requestedTlp,
          shareAnonymized,
          originLabel: shareAnonymized ? "Verified Peer Operator" : request.auth.sub,
          privacyRedactions: privacySummary(privacy),
        };
        resolution = {
          actionType,
          remediationSteps,
          evidenceRef: safeEvidenceRef === rawEvidenceRef ? "[PRIVATE_EVIDENCE_REFERENCE]" : safeEvidenceRef,
          firewallRule: isPublicAttackerIPv4(currentAlert.source_ip)
            ? `iptables -A INPUT -s ${currentAlert.source_ip} -j DROP`
            : null,
          submittedBy: sharedProof.originLabel,
          submittedAt,
          verifiedBy: verifiedDirectly ? request.auth.sub : null,
          verifiedAt: verifiedDirectly ? submittedAt : null,
          verificationNote: verifiedDirectly ? safeNote ?? null : null,
        };
        if (verifiedDirectly && !mongoStore.createStixMitigation) {
          response.status(503).json({ error: "STIX mitigation publishing is temporarily unavailable." });
          return;
        }
      }
      const alert = await mongoStore.triageAlert(request.params.id, {
        status: effectiveStatus,
        note: safeNote,
        resolution,
        privateVault,
        sharedProof,
      });
      if (!alert) {
        response.status(404).json({ error: "Alert not found." });
        return;
      }
      let mitigation;
      if (effectiveStatus === "resolved" && submitsResolution) {
        const { courseOfAction, relationship } = makeStixMitigation(alert);
        await mongoStore.createStixMitigation({
          alertId: alert.alert_id,
          courseOfAction,
          relationship,
          originOperatorId: alert.privateVault?.originOperatorId ?? request.requesterOperatorId,
        });
        mitigation = { course_of_action: courseOfAction, relationship };
      }
      response.json({
        alert: alertForRole(alert, request.auth.role),
        ...mitigation,
        privacyCheck: privacySummary(privacy),
      });
    } catch (error) {
      logDetection("error", "alert_triage_failed", {
        error: error instanceof Error ? error.message : String(error),
      });
      response.status(503).json({ error: "Alert triage is temporarily unavailable." });
    }
  });

  app.post("/api/alerts/:id/verify", async (request, response) => {
    if (request.auth.role !== "admin") {
      response.status(403).json({ error: "Only admins can verify resolutions." });
      return;
    }
    const { decision, note } = request.body ?? {};
    if (!["approve", "reject"].includes(decision)) {
      response.status(400).json({ error: "decision must be approve or reject." });
      return;
    }
    if (note !== undefined && (typeof note !== "string" || note.length > 1000)) {
      response.status(400).json({ error: "note must be a string of at most 1000 characters." });
      return;
    }
    const privacy = createPrivacyAccumulator();
    const safeNote = typeof note === "string" ? redactText(note, privacy) : note;
    if (!mongoStore.verifyAlert || (decision === "approve" && !mongoStore.createStixMitigation)) {
      response.status(503).json({ error: "Alert verification is temporarily unavailable." });
      return;
    }
    try {
      const alert = await mongoStore.verifyAlert(request.params.id, {
        decision,
        note: safeNote,
        verifiedBy: request.auth.sub,
      });
      if (!alert) {
        response.status(404).json({ error: "Alert not found." });
        return;
      }
      if (decision === "approve") {
        const { courseOfAction, relationship } = makeStixMitigation(alert);
        await mongoStore.createStixMitigation({
          alertId: alert.alert_id,
          courseOfAction,
          relationship,
          originOperatorId: alert.privateVault?.originOperatorId ?? request.requesterOperatorId,
        });
        response.json({
          alert: alertForRole(alert, request.auth.role),
          course_of_action: courseOfAction,
          relationship,
          privacyCheck: privacySummary(privacy),
        });
        return;
      }
      response.json({
        alert: alertForRole(alert, request.auth.role),
        privacyCheck: privacySummary(privacy),
      });
    } catch (error) {
      if (error?.code === "ALERT_NOT_PENDING") {
        response.status(409).json({ error: "Alert is not pending verification." });
        return;
      }
      logDetection("error", "alert_verification_failed", {
        error: error instanceof Error ? error.message : String(error),
      });
      response.status(503).json({ error: "Alert verification is temporarily unavailable." });
    }
  });

  app.get(["/api/stix/indicators", "/api/stix/bundle"], async (request, response) => {
    if (!mongoStore.listStixIndicators) {
      if (request.path === "/api/stix/bundle") {
        try {
          await recordFetchAudit(request, {
            channel: "stix_bundle_export",
            filters: { added_after: null, matchType: null, limit: null },
          });
        } catch {
          response.status(503).json({ error: "Fetch access audit is temporarily unavailable." });
          return;
        }
      }
      response.status(503).json({ error: "STIX indicators are temporarily unavailable." });
      return;
    }
    let exportAuditAttempted = false;
    try {
      const indicators = await mongoStore.listStixIndicators();
      const includeRestricted = request.query.includeRestricted === "true" &&
        request.auth.role === "admin";
      const restrictedIds = new Set(indicators
        .filter((object) => object.type === "course-of-action" &&
          object.labels?.some((label) => ["TLP:RED", "TLP:AMBER+STRICT"].includes(label)))
        .map((object) => object.id));
      const excludedRestrictedCount = includeRestricted ? 0 : indicators.filter((object) =>
        object.type === "course-of-action" && restrictedIds.has(object.id) ||
        object.type === "relationship" && restrictedIds.has(object.source_ref)).length;
      const sharedObjects = indicators
        .filter((object) => includeRestricted ||
          !(object.type === "course-of-action" && restrictedIds.has(object.id)) &&
          !(object.type === "relationship" && restrictedIds.has(object.source_ref)))
        .map(stripPrivateStixFields);
      const bundle = {
        type: "bundle",
        id: `bundle--${randomUUID()}`,
        objects: sharedObjects,
        x_fti_export_meta: {
          excludedRestrictedCount,
          exportedAt: new Date().toISOString(),
          standard: "STIX 2.1 / CACAO 2.0 / OpenC2 1.0 / TLP 2.0",
        },
      };
      if (request.path === "/api/stix/bundle") {
        exportAuditAttempted = true;
        await recordFetchAudit(request, {
          channel: "stix_bundle_export",
          filters: { added_after: null, matchType: null, limit: null },
          returnedCount: sharedObjects.length,
          blockedCount: excludedRestrictedCount,
          returnedIds: sharedObjects.map((object) => object.id),
        });
      }
      response.json(bundle);
    } catch (error) {
      if (request.path === "/api/stix/bundle" && !exportAuditAttempted) {
        try {
          await recordFetchAudit(request, {
            channel: "stix_bundle_export",
            filters: { added_after: null, matchType: null, limit: null },
          });
        } catch {
          // A failed audit write also prevents a successful export response.
        }
      }
      if (error?.message === "Fetch access audit is temporarily unavailable.") {
        response.status(503).json({ error: error.message });
        return;
      }
      logDetection("error", "stix_indicator_list_failed", {
        error: error instanceof Error ? error.message : String(error),
      });
      response.status(503).json({ error: "STIX indicators are temporarily unavailable." });
    }
  });

  app.post("/api/stix/verify-playbook", async (request, response) => {
    const supplied = request.body?.courseOfAction;
    let courseOfAction = supplied && typeof supplied === "object" && !Array.isArray(supplied)
      ? supplied
      : null;
    if (!courseOfAction && typeof request.body?.id === "string" && mongoStore.listStixIndicators) {
      try {
        courseOfAction = (await mongoStore.listStixIndicators())
          .find((object) => object.type === "course-of-action" && object.id === request.body.id) ?? null;
      } catch (error) {
        try {
          await recordFetchAudit(request, {
            channel: "verify_playbook",
            filters: { added_after: null, matchType: null, limit: null },
          });
        } catch {
          // Preserve the lookup failure response; audit failures are not exposed.
        }
        logDetection("error", "stix_playbook_lookup_failed", {
          error: error instanceof Error ? error.message : String(error),
        });
        response.status(503).json({ error: "Playbook verification is temporarily unavailable." });
        return;
      }
    }
    const verification = courseOfAction?.x_fti_verification;
    let valid = false;
    if (
      courseOfAction &&
      verification?.signatureAlgorithm === "HMAC-SHA256" &&
      verification?.hashAlgorithm === "sha256" &&
      typeof verification.signature === "string" &&
      typeof verification.evidenceHash === "string" &&
      typeof verification.tlpLevel === "string"
    ) {
      const expected = createHmac("sha256", playbookSigningSecret())
        .update(stableStringify(mitigationSignatureInput(courseOfAction)))
        .digest("hex");
      valid = secureEquals(verification.signature, expected);
    }
    try {
      await recordFetchAudit(request, {
        channel: "verify_playbook",
        filters: { added_after: null, matchType: null, limit: null },
        returnedCount: courseOfAction ? 1 : 0,
        blockedCount: 0,
        returnedIds: courseOfAction?.id ? [courseOfAction.id] : [],
      });
    } catch {
      response.status(503).json({ error: "Playbook verification is temporarily unavailable." });
      return;
    }
    response.json({ valid, algorithm: "HMAC-SHA256", checkedAt: new Date().toISOString() });
  });

  app.get("/api/threats", async (request, response) => {
    const rawLimit = request.query.limit ?? "50";
    const limit = Number(rawLimit);
    if (!Number.isInteger(limit) || limit < 1 || limit > 50) {
      response.status(400).json({
        error: "limit must be an integer between 1 and 50",
      });
      return;
    }
    if (!mongoStore.listCtiEvents) {
      response.json({
        simulated_detection_events: true,
        limit,
        total_available_in_local_artifact: artifacts.events.length,
        threats: artifacts.boundedEvents.slice(0, limit),
      });
      return;
    }
    try {
      const result = await mongoStore.listCtiEvents(limit);
      response.json({
        simulated_detection_events: !mongoStore.status().configured,
        limit,
        total: result.total,
        threats: result.events,
      });
    } catch (error) {
      logDetection("error", "cti_event_list_failed", {
        error: error instanceof Error ? error.message : String(error),
      });
      response.status(503).json({ error: "Threat intelligence records are temporarily unavailable." });
    }
  });

  app.get("/api/threats/:id", async (request, response) => {
    if (!mongoStore.getCtiEvent) {
      const threat = artifacts.boundedEvents.find(
        (event) => event.threat_id === request.params.id,
      );
      if (!threat) {
        response.status(404).json({ error: "Threat record not found in bounded API view" });
        return;
      }
      response.json(threat);
      return;
    }
    try {
      const event = await mongoStore.getCtiEvent(request.params.id);
      if (!event) {
        response.status(404).json({ error: "Threat intelligence event not found" });
        return;
      }
      response.json(event);
    } catch (error) {
      logDetection("error", "cti_event_retrieval_failed", {
        error: error instanceof Error ? error.message : String(error),
      });
      response.status(503).json({ error: "Threat intelligence record is temporarily unavailable." });
    }
  });

  app.get("/api/iocs", async (request, response) => {
    const page = Number(queryStringValue(request.query.page) ?? "1");
    const limit = Number(queryStringValue(request.query.limit) ?? "20");
    const search = queryStringValue(request.query.search)?.trim() || null;
    const iocType = queryStringValue(request.query.ioc_type)?.trim() || null;
    const attackType = queryStringValue(request.query.attack_type)?.trim() || null;
    if (!Number.isInteger(page) || page < 1) {
      response.status(400).json({ error: "page must be a positive integer" });
      return;
    }
    if (!Number.isInteger(limit) || limit < 1 || limit > 50) {
      response.status(400).json({ error: "limit must be an integer between 1 and 50" });
      return;
    }
    try {
      const result = await mongoStore.listIocs({ page, limit, search, iocType, attackType });
      response.json({
        iocs: result.iocs,
        total: result.total,
        pagination: { page, limit, total_pages: Math.ceil(result.total / limit) },
      });
    } catch (error) {
      logDetection("error", "ioc_list_failed", {
        error: error instanceof Error ? error.message : String(error),
      });
      response.status(503).json({ error: "IOC records are temporarily unavailable." });
    }
  });

  app.get("/api/iocs/:id", async (request, response) => {
    try {
      const ioc = await mongoStore.getIoc(request.params.id);
      if (!ioc) {
        response.status(404).json({ error: "IOC record not found" });
        return;
      }
      response.json(ioc);
    } catch (error) {
      logDetection("error", "ioc_retrieval_failed", {
        error: error instanceof Error ? error.message : String(error),
      });
      response.status(503).json({ error: "IOC record is temporarily unavailable." });
    }
  });

  app.get("/api/detections", async (request, response) => {
    const rawPage = queryStringValue(request.query.page) ?? "1";
    const rawLimit = queryStringValue(request.query.limit) ?? "10";
    const page = Number(rawPage);
    const limit = Number(rawLimit);
    const search = queryStringValue(request.query.search)?.trim() || null;
    const attackType = queryStringValue(request.query.attack_type)?.trim() || null;
    if (!Number.isInteger(page) || page < 1) {
      response.status(400).json({ error: "page must be a positive integer" });
      return;
    }
    if (!Number.isInteger(limit) || limit < 1 || limit > 50) {
      response.status(400).json({ error: "limit must be an integer between 1 and 50" });
      return;
    }
    if (request.query.search !== undefined && search === null) {
      response.status(400).json({ error: "search must be a string" });
      return;
    }
    if (request.query.attack_type !== undefined && attackType === null) {
      response.status(400).json({ error: "attack_type must be a string" });
      return;
    }
    try {
      const result = await mongoStore.listDetections({
        page,
        limit,
        search,
        attackType,
      });
      response.json({
        detections: result.detections,
        total: result.total,
        pagination: {
          page,
          limit,
          total_pages: Math.ceil(result.total / limit),
        },
      });
    } catch (error) {
      logDetection("error", "detection_list_failed", {
        error: error instanceof Error ? error.message : String(error),
      });
      response.status(503).json({ error: "Detection records are temporarily unavailable." });
    }
  });

  app.get("/api/detections/:id", async (request, response) => {
    try {
      const detection = await mongoStore.getDetection(request.params.id);
      if (!detection) {
        response.status(404).json({ error: "Detection record not found" });
        return;
      }
      response.json(detection);
    } catch (error) {
      logDetection("error", "detection_retrieval_failed", {
        error: error instanceof Error ? error.message : String(error),
      });
      response.status(503).json({ error: "Detection record is temporarily unavailable." });
    }
  });

  app.post("/api/detection", async (request, response) => {
    const traceId = requestId(request);
    const startedAt = performance.now();
    response.setHeader("X-Request-ID", traceId);
    logDetection("info", "detection_request_started", { request_id: traceId });
    if (!Buffer.isBuffer(request.body) || request.body.length === 0) {
      logDetection("error", "detection_request_rejected", {
        request_id: traceId,
        code: "EMPTY_CSV",
      });
      response.status(400).json({ error: "Send a non-empty CSV file with Content-Type text/csv." });
      return;
    }
    try {
      logDetection("info", "inference_call_started", { request_id: traceId });
      const result = await inference(request.body.toString("utf8"), traceId);
      let persistence = { configured: mongoStore.status().configured, persisted: false, status: "not_saved" };
      try {
        if (result.attack_events?.length && mongoStore.persistDetectionEvents) {
          await mongoStore.persistDetectionEvents(result.attack_events);
        }
      } catch (error) {
        logDetection("error", "detection_persistence_failed", {
          request_id: traceId,
          error: error instanceof Error ? error.message : String(error),
          stack: error instanceof Error ? error.stack : undefined,
        });
      }
      try {
        if (mongoStore.persistDetection) {
          const saved = await mongoStore.persistDetection({
            detection_id: traceId,
            created_at: new Date(),
            filename: request.get("X-Filename")?.trim() || "uploaded.csv",
            processed_rows: result.processed_rows,
            benign_count: result.benign_count,
            attack_count: result.attack_count,
            summary: result.summary,
            predictions: result.predictions,
            model_version: result.model_version,
            request_id: traceId,
          });
          persistence = { ...persistence, persisted: saved, status: saved ? "saved" : "not_saved" };
          if (saved && mongoStore.persistCtiEvents) {
            try {
              await mongoStore.persistCtiEvents({
                detectionId: traceId,
                predictions: result.predictions,
                modelVersion: result.model_version,
                createdAt: new Date(),
              });
            } catch (error) {
              logDetection("error", "cti_persistence_failed", {
                request_id: traceId,
                error: error instanceof Error ? error.message : String(error),
                stack: error instanceof Error ? error.stack : undefined,
              });
            }
          }
          if (saved && mongoStore.persistIocs) {
            try {
              const iocPersistence = await mongoStore.persistIocs({
                detectionId: traceId,
                predictions: result.predictions,
                modelVersion: result.model_version,
                createdAt: new Date(),
              });
              persistence = { ...persistence, iocs: iocPersistence };
            } catch (error) {
              logDetection("error", "ioc_persistence_failed", {
                request_id: traceId,
                error: error instanceof Error ? error.message : String(error),
                stack: error instanceof Error ? error.stack : undefined,
              });
              persistence = { ...persistence, iocs: { saved: false, count: 0, status: "failed" } };
            }
          }
        }
      } catch (error) {
        logDetection("error", "detection_persistence_failed", {
          request_id: traceId,
          error: error instanceof Error ? error.message : String(error),
          stack: error instanceof Error ? error.stack : undefined,
        });
      }
      logDetection("info", "detection_request_succeeded", {
        request_id: traceId,
        elapsed_ms: Math.round(performance.now() - startedAt),
        processed_rows: result.processed_rows,
      });
      response.json({ ...result, persistence });
    } catch (error) {
      const message = publicDetectionError(error);
      logDetection("error", "detection_request_failed", {
        request_id: traceId,
        elapsed_ms: Math.round(performance.now() - startedAt),
        code: error?.code ?? "DETECTION_FAILED",
        error: error instanceof Error ? error.message : String(error),
        stack: error instanceof Error ? error.stack : undefined,
      });
      response.status(error?.statusCode ?? (message.includes("limit") ? 413 : 400)).json({
        error: message,
        code: error?.code ?? "DETECTION_FAILED",
        request_id: traceId,
      });
    }
  });

  app.use((error, request, response, next) => {
    if (response.headersSent) {
      next(error);
      return;
    }
    if (error?.type === "entity.too.large") {
      response.status(413).json({
        error: request.path === "/api/detection"
          ? "The uploaded CSV exceeds the configured size limit."
          : "The request body exceeds the 100kb limit.",
      });
      return;
    }
    if (error?.type === "entity.parse.failed") {
      response.status(400).json({ error: "The request body contains invalid JSON." });
      return;
    }
    response.status(500).json({ error: "The request could not be processed." });
  });

  app.use((_request, response) => {
    response.status(404).json({ error: "Not found" });
  });

  return app;
}
