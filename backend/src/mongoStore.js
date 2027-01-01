import { MongoClient } from "mongodb";
import { isIP } from "node:net";
import { randomUUID } from "node:crypto";

function appendBounded(records, record, maxItems = 1000) {
  records.push(record);
  if (records.length > maxItems) records.splice(0, records.length - maxItems);
}

const IOC_FIELDS = new Map([
  ["ip.src", "ip"],
  ["ip.dst", "ip"],
  ["src_ip", "ip"],
  ["dst_ip", "ip"],
  ["source_ip", "ip"],
  ["destination_ip", "ip"],
  ["ipv4.src", "ip"],
  ["ipv4.dst", "ip"],
  ["domain", "domain"],
  ["hostname", "domain"],
  ["http.host", "domain"],
  ["dns.qry.name", "domain"],
  ["dns.resp.name", "domain"],
  ["url", "url"],
  ["full_url", "url"],
  ["http.request.full_uri", "url"],
  ["md5", "md5"],
  ["sha1", "sha1"],
  ["sha256", "sha256"],
  ["file_md5", "md5"],
  ["file_sha1", "sha1"],
  ["file_sha256", "sha256"],
  ["file_hash_md5", "md5"],
  ["file_hash_sha1", "sha1"],
  ["file_hash_sha256", "sha256"],
  ["file.md5", "md5"],
  ["file.sha1", "sha1"],
  ["file.sha256", "sha256"],
  ["file.hash.md5", "md5"],
  ["file.hash.sha1", "sha1"],
  ["file.hash.sha256", "sha256"],
]);

function validIoc(type, rawValue) {
  if (typeof rawValue !== "string" && typeof rawValue !== "number") return null;
  const value = String(rawValue).trim();
  if (!value) return null;
  if (type === "ip") return isIP(value) ? { value, normalizedValue: value } : null;
  if (type === "url") {
    try {
      const parsed = new URL(value);
      if (!["http:", "https:"].includes(parsed.protocol) || !parsed.hostname) return null;
      return { value, normalizedValue: parsed.href };
    } catch {
      return null;
    }
  }
  if (type === "domain") {
    if (value.length > 253 || !/^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\.?$/.test(value)) return null;
    return { value, normalizedValue: value.toLowerCase().replace(/\.$/, "") };
  }
  const lengths = { md5: 32, sha1: 40, sha256: 64 };
  return new RegExp(`^[a-fA-F0-9]{${lengths[type]}}$`).test(value)
    ? { value, normalizedValue: value.toLowerCase() }
    : null;
}

function extractIocs(predictions, detectionId, modelVersion, createdAt) {
  const records = [];
  const visit = (value, path, prediction, rowNumber) => {
    if (!value || typeof value !== "object" || Array.isArray(value)) return;
    for (const [field, fieldValue] of Object.entries(value)) {
      const fieldPath = path ? `${path}.${field}` : field;
      const type = IOC_FIELDS.get(fieldPath) ?? IOC_FIELDS.get(field);
      if (type) {
        const valid = validIoc(type, fieldValue);
        if (valid) {
          records.push({
            ioc_id: `${detectionId}:${rowNumber}:${type}:${valid.normalizedValue}:${fieldPath}`,
            ioc_type: type,
            value: valid.value,
            normalized_value: valid.normalizedValue,
            source_field: fieldPath,
            detection_id: detectionId,
            attack_type: prediction.predicted_class,
            row_number: rowNumber,
            model_score: Number.isFinite(Number(prediction.model_score)) ? Number(prediction.model_score) : null,
            model_version: modelVersion,
            created_at: createdAt,
            verification_status: "model_generated_unverified",
          });
        }
      } else if (fieldValue && typeof fieldValue === "object" && !Array.isArray(fieldValue)) {
        visit(fieldValue, fieldPath, prediction, rowNumber);
      }
    }
  };
  for (const [index, prediction] of (predictions ?? []).entries()) {
    const attackType = typeof prediction?.predicted_class === "string" ? prediction.predicted_class.trim() : "";
    if (!attackType || attackType.toLowerCase() === "benign") continue;
    visit(prediction, "", prediction, prediction.row_number ?? index + 1);
  }
  return records;
}

export class MongoStore {
  constructor({ uri, databaseName }) {
    this.uri = uri ?? process.env.MONGO_URI ?? process.env.MONGODB_URI;
    this.databaseName = databaseName;
    this.client = null;
    this.database = null;
    this.connected = false;
    this.error = null;
    this.memory = {
      alerts: [],
      ctiEvents: [],
      detections: [],
      detectionEvents: [],
      indicators: [],
      mitigations: [],
      fetchAudits: [],
      iocs: [],
      operatorReports: [],
    };
  }

  async connect() {
    if (!this.uri) {
      return;
    }
    try {
      this.client = new MongoClient(this.uri, { serverSelectionTimeoutMS: 1500 });
      await this.client.connect();
      this.database = this.client.db(this.databaseName);
      this.connected = true;
      this.error = null;
    } catch (error) {
      this.error = error instanceof Error ? error.message : String(error);
      this.connected = false;
    }
  }

  async persist(artifacts) {
    if (!this.connected) {
      if (!this.uri) {
        this.memory.ctiEvents = artifacts.boundedEvents.map((event) => ({
          ...event,
          event_id: event.event_id ?? event.threat_id,
        }));
      }
      return;
    }
    await this.database.collection("threat_summaries").replaceOne(
      { artifact_type: artifacts.summary.artifact_type },
      artifacts.summary,
      { upsert: true },
    );
    await this.database.collection("threat_events").createIndex(
      { threat_id: 1 },
      { unique: true },
    );
    if (artifacts.boundedEvents.length > 0) {
      await this.database.collection("threat_events").bulkWrite(
        artifacts.boundedEvents.map((event) => ({
          updateOne: {
            filter: { threat_id: event.threat_id },
            update: { $set: event },
            upsert: true,
          },
        })),
        { ordered: false },
      );
    }
  }

  async persistDetectionEvents(events) {
    if (events.length === 0) return;
    if (!this.uri) {
      for (const event of events) {
        this.memory.detectionEvents = this.memory.detectionEvents.filter(
          (stored) => stored.event_id !== event.event_id,
        );
        appendBounded(this.memory.detectionEvents, event);
      }
      return;
    }
    if (!this.connected) return;
    await this.database.collection("detection_events").createIndex(
      { event_id: 1 },
      { unique: true },
    );
    await this.database.collection("detection_events").bulkWrite(
      events.map((event) => ({
        updateOne: {
          filter: { event_id: event.event_id },
          update: { $set: event },
          upsert: true,
        },
      })),
      { ordered: false },
    );
  }

  async persistDetection(detection) {
    if (!this.uri) {
      this.memory.detections = this.memory.detections.filter(
        (stored) => stored.detection_id !== detection.detection_id,
      );
      appendBounded(this.memory.detections, structuredClone(detection));
      return true;
    }
    if (!this.connected) return false;
    const collection = this.database.collection("detections");
    await collection.createIndex({ detection_id: 1 }, { unique: true });
    await collection.createIndex({ created_at: 1 });
    await collection.replaceOne(
      { detection_id: detection.detection_id },
      detection,
      { upsert: true },
    );
    return true;
  }

  async persistCtiEvents({ detectionId, predictions, modelVersion, createdAt }) {
    if ((!this.connected && this.uri) || !predictions?.length) return;
    const eventsByAttackType = new Map();
    for (const prediction of predictions) {
      const attackType = prediction.predicted_class;
      if (!attackType || attackType.toLowerCase() === "benign") continue;
      const score = Number(prediction.model_score);
      const current = eventsByAttackType.get(attackType) ?? {
        scores: [],
        predicted_count: 0,
      };
      current.predicted_count += 1;
      if (Number.isFinite(score)) current.scores.push(score);
      eventsByAttackType.set(attackType, current);
    }
    if (eventsByAttackType.size === 0) return;

    if (!this.uri) {
      for (const [attackType, values] of eventsByAttackType) {
        const scores = values.scores;
        const event = {
          event_id: `${detectionId}:${attackType}`,
          detection_id: detectionId,
          attack_type: attackType,
          predicted_count: values.predicted_count,
          average_model_score: scores.length
            ? scores.reduce((sum, score) => sum + score, 0) / scores.length
            : null,
          maximum_model_score: scores.length ? Math.max(...scores) : null,
          model_version: modelVersion,
          created_at: createdAt,
          verification_status: "model_generated_unverified",
        };
        this.memory.ctiEvents = this.memory.ctiEvents.filter(
          (stored) => stored.event_id !== event.event_id,
        );
        appendBounded(this.memory.ctiEvents, event);
      }
      return;
    }
    const collection = this.database.collection("cti_events");
    await collection.createIndex(
      { detection_id: 1, attack_type: 1 },
      { unique: true },
    );
    await collection.bulkWrite(
      [...eventsByAttackType.entries()].map(([attackType, values]) => {
        const scores = values.scores;
        return {
          updateOne: {
            filter: { detection_id: detectionId, attack_type: attackType },
            update: {
              $set: {
                event_id: `${detectionId}:${attackType}`,
                detection_id: detectionId,
                attack_type: attackType,
                predicted_count: values.predicted_count,
                average_model_score: scores.length
                  ? scores.reduce((sum, score) => sum + score, 0) / scores.length
                  : null,
                maximum_model_score: scores.length ? Math.max(...scores) : null,
                model_version: modelVersion,
                created_at: createdAt,
                verification_status: "model_generated_unverified",
              },
            },
            upsert: true,
          },
        };
      }),
      { ordered: false },
    );
  }

  async persistIocs({ detectionId, predictions, modelVersion, createdAt }) {
      if (!this.uri) {
        const records = extractIocs(predictions, detectionId, modelVersion, createdAt);
        for (const record of records) {
          const index = this.memory.iocs.findIndex((stored) => stored.ioc_id === record.ioc_id);
          if (index >= 0) this.memory.iocs[index] = record;
          else appendBounded(this.memory.iocs, record, 5000);
        }
        return {
          saved: records.length > 0,
          count: records.length,
          status: records.length > 0 ? "saved" : "empty",
        };
      }
      if (!this.connected) return { saved: false, count: 0, status: "not_saved" };
      const records = extractIocs(predictions, detectionId, modelVersion, createdAt);
      if (!records.length) return { saved: false, count: 0, status: "empty" };
      const collection = this.database.collection("iocs");
      await collection.createIndex(
        { detection_id: 1, ioc_type: 1, normalized_value: 1, source_field: 1, row_number: 1 },
        { unique: true },
      );
      const result = await collection.bulkWrite(
        records.map((record) => ({
          updateOne: {
            filter: { ioc_id: record.ioc_id },
            update: { $set: record },
            upsert: true,
          },
        })),
        { ordered: false },
      );
      const count = (result.upsertedCount ?? 0) + (result.matchedCount ?? 0);
      return { saved: count > 0, count, status: count > 0 ? "saved" : "not_saved" };
    }

  async listIocs({ page, limit, search, iocType, attackType }) {
      if (!this.uri) {
        const filtered = this.memory.iocs.filter((ioc) =>
          (!search || ioc.normalized_value.toLowerCase().includes(search.toLowerCase())) &&
          (!iocType || ioc.ioc_type === iocType) &&
          (!attackType || ioc.attack_type === attackType));
        const iocs = filtered.sort((left, right) =>
          new Date(right.created_at).getTime() - new Date(left.created_at).getTime());
        return { iocs: iocs.slice((page - 1) * limit, page * limit), total: iocs.length };
      }
      if (!this.connected) throw new Error("MongoDB is not connected");
      const collection = this.database.collection("iocs");
      const query = { verification_status: "model_generated_unverified" };
      if (search) {
        const escapedSearch = search.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        query.normalized_value = { $regex: escapedSearch, $options: "i" };
      }
      if (iocType) query.ioc_type = iocType;
      if (attackType) query.attack_type = attackType;
      const [total, iocs] = await Promise.all([
        collection.countDocuments(query),
        collection.find(query).sort({ created_at: -1 }).skip((page - 1) * limit).limit(limit).toArray(),
      ]);
      return { iocs, total };
    }

  async getIoc(iocId) {
      if (!this.uri) return this.memory.iocs.find((ioc) => ioc.ioc_id === iocId) ?? null;
      if (!this.connected) throw new Error("MongoDB is not connected");
      return this.database.collection("iocs").findOne({
        ioc_id: iocId,
        verification_status: "model_generated_unverified",
      });
    }

  async listCtiEvents(limit = 50) {
    if (!this.uri) {
      const events = [...this.memory.ctiEvents]
        .sort((left, right) => new Date(right.created_at).getTime() - new Date(left.created_at).getTime())
        .slice(0, limit);
      return { events, total: this.memory.ctiEvents.length };
    }
    if (!this.connected) {
      throw new Error("MongoDB is not connected");
    }
    const collection = this.database.collection("cti_events");
    const [events, total] = await Promise.all([
      collection.find({}).sort({ created_at: -1 }).limit(limit).toArray(),
      collection.countDocuments({}),
    ]);
    return { events, total };
  }

  async getCtiEvent(eventId) {
    if (!this.uri) {
      return this.memory.ctiEvents.find(
        (event) => event.event_id === eventId || event.threat_id === eventId,
      ) ?? null;
    }
    if (!this.connected) {
      throw new Error("MongoDB is not connected");
    }
    return this.database.collection("cti_events").findOne({ event_id: eventId });
  }

  async listDetections({ page, limit, search, attackType }) {
    if (!this.uri) {
      const normalizedSearch = search?.toLowerCase();
      const filtered = this.memory.detections.filter((detection) =>
        (!normalizedSearch ||
          detection.detection_id.toLowerCase().includes(normalizedSearch) ||
          detection.filename.toLowerCase().includes(normalizedSearch)) &&
        (!attackType || detection.summary?.groups?.some((group) => group.attack_type === attackType)));
      const detections = [...filtered]
        .sort((left, right) => new Date(right.created_at).getTime() - new Date(left.created_at).getTime())
        .slice((page - 1) * limit, page * limit)
        .map(({ predictions: _predictions, ...detection }) => detection);
      return { detections, total: filtered.length };
    }
    if (!this.connected) {
      throw new Error("MongoDB is not connected");
    }
    const collection = this.database.collection("detections");
    const query = {};
    if (search) {
      const escapedSearch = search.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      query.$or = [
        { detection_id: { $regex: escapedSearch, $options: "i" } },
        { filename: { $regex: escapedSearch, $options: "i" } },
      ];
    }
    if (attackType) {
      query["summary.groups.attack_type"] = attackType;
    }

    const total = await collection.countDocuments(query);
    const detections = await collection
      .find(query, { projection: { predictions: 0 } })
      .sort({ created_at: -1 })
      .skip((page - 1) * limit)
      .limit(limit)
      .toArray();
    return { detections, total };
  }

  async getDetection(detectionId) {
    if (!this.uri) {
      return this.memory.detections.find((detection) => detection.detection_id === detectionId) ?? null;
    }
    if (!this.connected) {
      throw new Error("MongoDB is not connected");
    }
    return this.database.collection("detections").findOne({
      detection_id: detectionId,
    });
  }

  status() {
    return {
      configured: Boolean(this.uri),
      connected: this.connected,
      error: this.error ? "MongoDB connection unavailable" : null,
      storage_mode: this.uri ? (this.connected ? "mongodb" : "unavailable") : "memory",
    };
  }

  async createAlert(alert) {
    this.assertWritable();
    if (!this.uri) {
      appendBounded(this.memory.alerts, structuredClone(alert));
      return structuredClone(alert);
    }
    const collection = this.database.collection("alerts");
    await collection.createIndex({ alert_id: 1 }, { unique: true });
    await collection.replaceOne({ alert_id: alert.alert_id }, alert, { upsert: true });
    return alert;
  }

  async listAlerts() {
    this.assertWritable();
    if (!this.uri) {
      return this.memory.alerts
        .map((alert) => structuredClone(alert))
        .sort((left, right) =>
          new Date(right.created_at).getTime() - new Date(left.created_at).getTime());
    }
    return this.database.collection("alerts")
      .find({})
      .sort({ created_at: -1 })
      .toArray();
  }

  async getAlert(alertId) {
    this.assertWritable();
    if (!this.uri) {
      const alert = this.memory.alerts.find((record) => record.alert_id === alertId);
      return alert ? structuredClone(alert) : null;
    }
    return this.database.collection("alerts").findOne({ alert_id: alertId });
  }

  async triageAlert(alertId, {
    status,
    note,
    resolution,
    privateVault,
    sharedProof,
    expectedStatus,
  }) {
    this.assertWritable();
    if (!this.uri) {
      const alert = this.memory.alerts.find((record) => record.alert_id === alertId);
      if (!alert) return null;
      if (expectedStatus && alert.status !== expectedStatus) return null;
      alert.status = status;
      alert.updated_at = new Date();
      if (note === undefined) delete alert.note;
      else alert.note = note;
      if (resolution !== undefined) alert.resolution = structuredClone(resolution);
      if (privateVault !== undefined) alert.privateVault = structuredClone(privateVault);
      if (sharedProof !== undefined) alert.sharedProof = structuredClone(sharedProof);
      return structuredClone(alert);
    }
    const collection = this.database.collection("alerts");
    const update = { $set: { status, updated_at: new Date() } };
    const filter = { alert_id: alertId };
    if (expectedStatus) filter.status = expectedStatus;
    if (resolution !== undefined) update.$set.resolution = resolution;
    if (privateVault !== undefined) update.$set.privateVault = privateVault;
    if (sharedProof !== undefined) update.$set.sharedProof = sharedProof;
    if (note === undefined) update.$unset = { note: "" };
    else update.$set.note = note;
    const result = await collection.updateOne(filter, update);
    if (!result.matchedCount) return null;
    return collection.findOne({ alert_id: alertId });
  }

  async verifyAlert(alertId, { decision, note, verifiedBy }) {
    const alert = await this.getAlert(alertId);
    if (!alert) return null;
    if (alert.status !== "pending_verification") {
      const error = new Error("Alert is not pending verification.");
      error.code = "ALERT_NOT_PENDING";
      throw error;
    }
    const resolution = {
      ...alert.resolution,
      verifiedBy,
      verifiedAt: new Date(),
      verificationNote: note ?? (decision === "reject" ? "Rejected by administrator." : null),
    };
    const updatedAlert = await this.triageAlert(alertId, {
      status: decision === "approve" ? "resolved" : "acknowledged",
      resolution,
      expectedStatus: "pending_verification",
    });
    if (!updatedAlert) {
      const error = new Error("Alert is not pending verification.");
      error.code = "ALERT_NOT_PENDING";
      throw error;
    }
    return updatedAlert;
  }

  async createStixMitigation({ alertId, courseOfAction, relationship, originOperatorId }) {
    this.assertWritable();
    const stored = {
      alert_id: alertId,
      course_of_action: structuredClone(courseOfAction),
      relationship: relationship ? structuredClone(relationship) : null,
      originOperatorId: originOperatorId ?? null,
    };
    if (!this.uri) {
      const index = this.memory.mitigations.findIndex((record) => record.alert_id === alertId);
      if (index === -1) appendBounded(this.memory.mitigations, stored);
      else this.memory.mitigations[index] = stored;
      return structuredClone(stored);
    }
    const collection = this.database.collection("stix_mitigations");
    await collection.createIndex({ alert_id: 1 }, { unique: true });
    await collection.replaceOne({ alert_id: alertId }, stored, { upsert: true });
    return stored;
  }

  async createStixIndicator(indicator, signature, originOperatorId) {
    this.assertWritable();
    if (!this.uri) {
      const existing = this.memory.indicators.findIndex(
        (record) => record.indicator.id === indicator.id,
      );
      const stored = {
        indicator: structuredClone(indicator),
        signature,
        originOperatorId: originOperatorId ?? null,
      };
      if (existing === -1) appendBounded(this.memory.indicators, stored);
      else this.memory.indicators[existing] = stored;
      return structuredClone(stored);
    }
    const collection = this.database.collection("stix_indicators");
    await collection.createIndex({ "indicator.id": 1 }, { unique: true });
    const stored = { indicator, signature, originOperatorId: originOperatorId ?? null };
    await collection.replaceOne({ "indicator.id": indicator.id }, stored, { upsert: true });
    return stored;
  }

  async listStixIndicators() {
    this.assertWritable();
    const withOrigin = (object, originOperatorId) => ({
      ...structuredClone(object),
      ...(originOperatorId ? { originOperatorId } : {}),
    });
    if (!this.uri) {
      return [
        ...this.memory.indicators.map(({ indicator, originOperatorId }) =>
          withOrigin(indicator, originOperatorId)),
        ...this.memory.mitigations.flatMap(({ course_of_action, relationship, originOperatorId }) =>
          [course_of_action, relationship].filter(Boolean)
            .map((object) => withOrigin(object, originOperatorId))),
      ].sort((left, right) =>
        new Date(right.created).getTime() - new Date(left.created).getTime());
    }
    const [records, mitigations] = await Promise.all([
      this.database.collection("stix_indicators")
        .find({}, { projection: { _id: 0, indicator: 1, originOperatorId: 1 } })
        .toArray(),
      this.database.collection("stix_mitigations")
        .find({}, { projection: { _id: 0, course_of_action: 1, relationship: 1, originOperatorId: 1 } })
        .toArray(),
    ]);
    return [
      ...records.map(({ indicator, originOperatorId }) => withOrigin(indicator, originOperatorId)),
      ...mitigations.flatMap(({ course_of_action, relationship, originOperatorId }) =>
        [course_of_action, relationship].filter(Boolean)
          .map((object) => withOrigin(object, originOperatorId))),
    ].sort((left, right) =>
      new Date(right.created).getTime() - new Date(left.created).getTime());
  }

  async createFetchAuditLog(entry) {
    this.assertWritable();
    const record = {
      id: randomUUID(),
      timestamp: entry.timestamp ?? new Date().toISOString(),
      channel: entry.channel,
      endpoint: entry.endpoint,
      requesterOperatorId: entry.requesterOperatorId,
      authMethod: entry.authMethod,
      requesterRole: entry.requesterRole,
      collectionId: entry.collectionId ?? null,
      filters: {
        added_after: entry.filters?.added_after ?? null,
        matchType: entry.filters?.matchType ?? null,
        limit: entry.filters?.limit ?? null,
      },
      returnedCount: Number(entry.returnedCount) || 0,
      blockedCount: Number(entry.blockedCount) || 0,
      returnedIds: Array.isArray(entry.returnedIds) ? entry.returnedIds.slice(0, 50) : [],
      retentionPolicy: "dpdp-1yr-log-retention",
    };
    if (!this.uri) {
      appendBounded(this.memory.fetchAudits, structuredClone(record), 10000);
      return structuredClone(record);
    }
    const collection = this.database.collection("feed_access_audit");
    await collection.createIndex({ timestamp: -1 });
    await collection.insertOne(record);
    return structuredClone(record);
  }

  async listFetchAuditLogs({ limit = 50, requesterOperatorId, requesterRole } = {}) {
    this.assertWritable();
    if (!this.uri) {
      return this.memory.fetchAudits
        .filter((record) => requesterRole === "admin" ||
          record.requesterOperatorId === requesterOperatorId)
        .sort((left, right) =>
          right.timestamp.localeCompare(left.timestamp) || right.id.localeCompare(left.id))
        .slice(0, limit)
        .map((record) => structuredClone(record));
    }
    const query = requesterRole === "admin" ? {} : { requesterOperatorId };
    return this.database.collection("feed_access_audit")
      .find(query, { projection: { _id: 0 } })
      .sort({ timestamp: -1, id: -1 })
      .limit(limit)
      .toArray();
  }

  async createOperatorReport({ operator, report, received_at }) {
    this.assertWritable();
    const stored = {
      report_id: randomUUID(),
      operator,
      report: structuredClone(report),
      received_at,
    };
    if (!this.uri) {
      appendBounded(this.memory.operatorReports, stored);
      return structuredClone(stored);
    }
    await this.database.collection("operator_reports").insertOne(stored);
    return stored;
  }

  assertWritable() {
    if (this.uri && !this.connected) throw new Error("MongoDB is not connected");
  }

  async close() {
    await this.client?.close();
  }
}
