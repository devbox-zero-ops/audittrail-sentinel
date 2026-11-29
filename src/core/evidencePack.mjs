/**
 * AuditTrail Sentinel — Evidence Pack Generator & Cryptographic Digest
 * Produces canonical JSON snapshots, deterministic SHA-256 tamper-evident digests,
 * and XSS-safe Confluence Storage Format (XHTML) Audit Evidence Packs.
 */

import crypto from 'node:crypto';

export const EVIDENCE_SCHEMA_VERSION = '1.0.0';

/**
 * Recursively sorts object keys for canonical, deterministic JSON serialization.
 */
export function canonicalizeValue(value) {
  if (value === null || value === undefined) return null;
  if (Array.isArray(value)) {
    return value.map((item) => canonicalizeValue(item));
  }
  if (typeof value === 'object') {
    const sorted = {};
    for (const key of Object.keys(value).sort()) {
      const v = value[key];
      if (v !== undefined) {
        sorted[key] = canonicalizeValue(v);
      }
    }
    return sorted;
  }
  return value;
}

/**
 * Produces a deterministic canonical JSON string with sorted keys and no whitespace variance.
 */
export function canonicalStringify(value) {
  return JSON.stringify(canonicalizeValue(value));
}

/**
 * Computes a deterministic lowercase hex SHA-256 digest over any JSON-serializable payload.
 */
export function computeSha256Digest(payload) {
  const serialized = typeof payload === 'string' ? payload : canonicalStringify(payload);
  return crypto.createHash('sha256').update(serialized, 'utf8').digest('hex');
}

/**
 * Verifies a snapshot against an expected SHA-256 hex digest using constant-time comparison.
 */
export function verifyEvidenceDigest(snapshot, expectedDigest) {
  if (typeof expectedDigest !== 'string' || !/^[a-f0-9]{64}$/i.test(expectedDigest)) {
    return false;
  }
  const actualHex = computeSha256Digest(snapshot);
  const actualBuf = Buffer.from(actualHex, 'hex');
  const expectedBuf = Buffer.from(expectedDigest.toLowerCase(), 'hex');
  if (actualBuf.length !== expectedBuf.length) return false;
  return crypto.timingSafeEqual(actualBuf, expectedBuf);
}

/**
 * Escapes text for safe inclusion in Confluence Storage Format (XHTML).
 */
export function escapeXml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function gradeToMacroColor(grade) {
  if (grade === 'PASS') return 'Green';
  if (grade === 'WARN') return 'Yellow';
  return 'Red';
}

function statusToMacroColor(status) {
  if (status === 'PASS') return 'Green';
  if (status === 'WARN') return 'Yellow';
  return 'Red';
}

/**
 * Builds the canonical JSON snapshot object that gets hashed with SHA-256.
 */
export function buildCanonicalSnapshot(evaluation, options = {}) {
  const generatedAt = options.generatedAt || evaluation.evaluatedAt || new Date().toISOString();
  return canonicalizeValue({
    schemaVersion: EVIDENCE_SCHEMA_VERSION,
    generator: 'AuditTrail Sentinel',
    generatedAt,
    issueKey: evaluation.issueKey,
    issueType: evaluation.issueType,
    summary: evaluation.summary || '',
    severity: evaluation.severity,
    frameworks: evaluation.frameworks || [],
    score: evaluation.score,
    maxScore: evaluation.maxScore ?? 100,
    grade: evaluation.grade,
    passed: Boolean(evaluation.passed),
    actors: evaluation.actors || {},
    controls: (evaluation.controls || []).map((c) => ({
      id: c.id,
      name: c.name,
      score: c.score,
      weight: c.weight,
      status: c.status,
      frameworks: c.frameworks || [],
      details: c.details || '',
    })),
    findings: (evaluation.findings || []).map((f) => ({
      controlId: f.controlId,
      code: f.code,
      severity: f.severity,
      frameworks: f.frameworks || [],
      message: f.message,
      remediation: f.remediation,
    })),
    remediationChecklist: evaluation.remediationChecklist || [],
  });
}

/**
 * Renders a structured Confluence Storage Format (XHTML) Audit Evidence Pack.
 */
export function renderConfluenceStorageXhtml(snapshot, digest) {
  const gradeColor = gradeToMacroColor(snapshot.grade);
  const frameworksText = (snapshot.frameworks || []).join(', ');

  const controlRows = (snapshot.controls || [])
    .map((ctrl) => {
      const color = statusToMacroColor(ctrl.status);
      return [
        '<tr>',
        `<td><code>${escapeXml(ctrl.id)}</code></td>`,
        `<td>${escapeXml(ctrl.name)}</td>`,
        `<td>${escapeXml((ctrl.frameworks || []).join(', '))}</td>`,
        `<td>${escapeXml(ctrl.score)} / ${escapeXml(ctrl.weight)}</td>`,
        `<td><ac:structured-macro ac:name="status"><ac:parameter ac:name="colour">${color}</ac:parameter><ac:parameter ac:name="title">${escapeXml(ctrl.status)}</ac:parameter></ac:structured-macro></td>`,
        `<td>${escapeXml(ctrl.details)}</td>`,
        '</tr>',
      ].join('');
    })
    .join('\n');

  const findingsSection =
    (snapshot.findings || []).length === 0
      ? '<p>No compliance findings detected. All evaluated controls satisfied.</p>'
      : [
          '<table><thead><tr><th>Severity</th><th>Control</th><th>Code</th><th>Finding</th><th>Remediation</th></tr></thead><tbody>',
          ...(snapshot.findings || []).map(
            (f) =>
              `<tr><td><strong>${escapeXml(f.severity)}</strong></td><td><code>${escapeXml(f.controlId)}</code></td><td><code>${escapeXml(f.code)}</code></td><td>${escapeXml(f.message)}</td><td>${escapeXml(f.remediation)}</td></tr>`
          ),
          '</tbody></table>',
        ].join('\n');

  const actors = snapshot.actors || {};
  const actorsTable = [
    '<table><thead><tr><th>Role</th><th>Recorded Identity</th></tr></thead><tbody>',
    `<tr><td>Reporter</td><td>${escapeXml(actors.reporter || 'Unassigned')}</td></tr>`,
    `<tr><td>Implementer / Assignee</td><td>${escapeXml(actors.assignee || 'Unassigned')}</td></tr>`,
    `<tr><td>Independent Approver</td><td>${escapeXml(actors.approver || 'Missing')}</td></tr>`,
    `<tr><td>Deployer</td><td>${escapeXml(actors.deployer || 'Unassigned')}</td></tr>`,
    '</tbody></table>',
  ].join('\n');

  return [
    `<ac:structured-macro ac:name="info"><ac:rich-text-body>`,
    `<p><strong>AuditTrail Sentinel Compliance Record</strong> — Issue <code>${escapeXml(snapshot.issueKey)}</code> (${escapeXml(snapshot.issueType)} / ${escapeXml(snapshot.severity)})</p>`,
    `<p>Compliance Score: <strong>${escapeXml(snapshot.score)} / ${escapeXml(snapshot.maxScore)}</strong> `,
    `<ac:structured-macro ac:name="status"><ac:parameter ac:name="colour">${gradeColor}</ac:parameter><ac:parameter ac:name="title">${escapeXml(snapshot.grade)}</ac:parameter></ac:structured-macro></p>`,
    `<p>Frameworks Evaluated: ${escapeXml(frameworksText)} | Generated (UTC): <code>${escapeXml(snapshot.generatedAt)}</code></p>`,
    `</ac:rich-text-body></ac:structured-macro>`,
    `<h2>1. Issue Summary &amp; Separation of Duties</h2>`,
    `<p><strong>Summary:</strong> ${escapeXml(snapshot.summary || 'N/A')}</p>`,
    actorsTable,
    `<h2>2. Control Breakdown</h2>`,
    `<table><thead><tr><th>Control ID</th><th>Control Name</th><th>Framework Mapping</th><th>Score</th><th>Status</th><th>Evidence Summary</th></tr></thead><tbody>`,
    controlRows,
    `</tbody></table>`,
    `<h2>3. Compliance Findings &amp; Remediation</h2>`,
    findingsSection,
    `<h2>4. Tamper-Evident Cryptographic Digest</h2>`,
    `<ac:structured-macro ac:name="code"><ac:parameter ac:name="language">text</ac:parameter><ac:plain-text-body><![CDATA[Schema Version: ${snapshot.schemaVersion}`,
    `Algorithm: SHA-256 (Canonical JSON)`,
    `Issue Key: ${snapshot.issueKey}`,
    `Timestamp (UTC): ${snapshot.generatedAt}`,
    `SHA-256 Digest: ${digest}]]></ac:plain-text-body></ac:structured-macro>`,
  ].join('\n');
}

/**
 * Generates the complete Audit Evidence Pack: canonical JSON, SHA-256 digest, and Confluence Storage XHTML.
 */
export function generateEvidencePack(evaluation, options = {}) {
  const spaceKey = String(options.spaceKey || 'COMP').trim().toUpperCase();
  const snapshot = buildCanonicalSnapshot(evaluation, options);
  const canonicalJson = canonicalStringify(snapshot);
  const digest = computeSha256Digest(canonicalJson);
  const storageXhtml = renderConfluenceStorageXhtml(snapshot, digest);
  const title =
    options.title ||
    `Audit Evidence Pack — ${snapshot.issueKey} (${snapshot.grade} ${snapshot.score}/${snapshot.maxScore})`;

  return {
    title,
    spaceKey,
    issueKey: snapshot.issueKey,
    generatedAt: snapshot.generatedAt,
    algorithm: 'SHA-256',
    schemaVersion: snapshot.schemaVersion,
    digest,
    canonicalJson,
    snapshot,
    storageXhtml,
  };
}
