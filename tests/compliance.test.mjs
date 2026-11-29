import test from 'node:test';
import assert from 'node:assert/strict';

import {
  CONTROL_CATALOG,
  SUPPORTED_FRAMEWORKS,
  evaluateCompliance,
  normalizeJiraIssue,
  verifySeparationOfDuties,
} from '../src/core/complianceEngine.mjs';
import {
  canonicalStringify,
  computeSha256Digest,
  generateEvidencePack,
  verifyEvidenceDigest,
} from '../src/core/evidencePack.mjs';
import { createAuditTrailHandlers } from '../src/core/actionHandlers.mjs';

const FIXED_NOW = '2026-12-01T12:00:00.000Z';

function buildCompliantIssue(overrides = {}) {
  return {
    key: 'SEC-101',
    summary: 'Rotate TLS certificates for payment gateway cluster',
    issueType: 'Change Request',
    severity: 'CRITICAL',
    reporter: { accountId: 'acc-alice', displayName: 'Alice' },
    assignee: { accountId: 'acc-bob', displayName: 'Bob' },
    approver: { accountId: 'acc-carol', displayName: 'Carol' },
    deployer: { accountId: 'acc-dave', displayName: 'Dave' },
    environment: 'production',
    riskLevel: 'High',
    rollbackPlan: 'Revert ingress secret to previous KMS version v41.',
    affectedSystems: ['payment-gateway', 'api-edge'],
    createdAt: '2026-12-01T09:00:00.000Z',
    resolvedAt: '2026-12-01T11:30:00.000Z',
    linkedPullRequests: ['https://github.com/acme/payments/pull/482'],
    confluencePages: ['https://acme.atlassian.net/wiki/spaces/COMP/pages/99102/SEC-101-RCA'],
    ...overrides,
  };
}

test('1. Fully compliant CRITICAL change request scores 100 and grades PASS', () => {
  const result = evaluateCompliance(buildCompliantIssue(), { now: FIXED_NOW });

  assert.equal(result.issueKey, 'SEC-101');
  assert.equal(result.score, 100);
  assert.equal(result.maxScore, 100);
  assert.equal(result.grade, 'PASS');
  assert.equal(result.passed, true);
  assert.equal(result.findings.length, 0);
  assert.deepEqual(result.frameworks, [...SUPPORTED_FRAMEWORKS]);
  assert.equal(result.controls.length, Object.keys(CONTROL_CATALOG).length);
});

test('2. SoD violation: reporter self-approving triggers CRITICAL finding and FAIL grade', () => {
  const issue = buildCompliantIssue({
    approver: { accountId: 'acc-alice' }, // same as reporter
  });
  const sod = verifySeparationOfDuties(issue);
  const result = evaluateCompliance(issue, { now: FIXED_NOW });

  assert.equal(sod.compliant, false);
  assert.equal(sod.hasCriticalViolation, true);
  assert.ok(sod.violations.some((v) => v.code === 'SOD_APPROVER_IS_REPORTER'));
  assert.equal(result.grade, 'FAIL');
  assert.equal(result.passed, false);
  assert.equal(result.score, 70); // 100 - 30 SoD weight
});

test('3. SoD violation: approver == deployer and approver == assignee are both caught', () => {
  const issue = buildCompliantIssue({
    assignee: 'acc-carol',
    approver: 'acc-carol',
    deployer: 'acc-carol',
  });
  const sod = verifySeparationOfDuties(issue);

  assert.equal(sod.compliant, false);
  assert.equal(sod.hasCriticalViolation, true);
  assert.ok(sod.violations.some((v) => v.code === 'SOD_APPROVER_IS_IMPLEMENTER'));
  assert.ok(sod.violations.some((v) => v.code === 'SOD_APPROVER_IS_DEPLOYER'));
});

test('4. SoD violation: missing approver results in CRITICAL finding and FAIL grade', () => {
  const issue = buildCompliantIssue({ approver: null });
  const result = evaluateCompliance(issue, { now: FIXED_NOW });

  assert.equal(result.grade, 'FAIL');
  assert.ok(result.findings.some((f) => f.code === 'SOD_MISSING_APPROVER'));
  assert.ok(result.remediationChecklist.length >= 1);
});

test('5. Missing PR / change evidence deducts 20 points and grades WARN when other controls pass', () => {
  const issue = buildCompliantIssue({
    linkedPullRequests: [],
    evidenceLinks: [],
    remoteLinks: [],
  });
  const result = evaluateCompliance(issue, { now: FIXED_NOW });

  assert.equal(result.score, 80);
  assert.equal(result.grade, 'WARN');
  assert.equal(result.passed, false);
  assert.ok(result.findings.some((f) => f.code === 'MISSING_PR_EVIDENCE'));
});

test('6. Missing Confluence RCA link deducts 20 points and flags SOC-2/ISO-27001/HIPAA control', () => {
  const issue = buildCompliantIssue({
    confluencePages: [],
    remoteLinks: [],
  });
  const result = evaluateCompliance(issue, { now: FIXED_NOW, frameworks: ['SOC-2', 'HIPAA'] });

  assert.equal(result.score, 80);
  assert.equal(result.grade, 'WARN');
  assert.deepEqual(result.frameworks, ['SOC-2', 'HIPAA']);
  const rcaFinding = result.findings.find((f) => f.code === 'MISSING_CONFLUENCE_RCA');
  assert.ok(rcaFinding);
  assert.ok(rcaFinding.frameworks.some((f) => f.startsWith('SOC-2')));
  assert.ok(rcaFinding.frameworks.some((f) => f.startsWith('HIPAA')));
});

test('7. SLA breach detection flags elapsed time exceeding severity threshold (CRITICAL > 4h)', () => {
  const issue = buildCompliantIssue({
    createdAt: '2026-12-01T01:00:00.000Z',
    resolvedAt: '2026-12-01T08:00:00.000Z', // 7 hours > 4h SLA for CRITICAL
  });
  const result = evaluateCompliance(issue, { now: FIXED_NOW });

  assert.equal(result.score, 85);
  assert.equal(result.grade, 'FAIL'); // CRITICAL SLA breach is a CRITICAL finding
  assert.ok(result.findings.some((f) => f.code === 'SLA_BREACHED' && f.severity === 'CRITICAL'));
});

test('8. Severity-based mandatory fields: CRITICAL incident requires rootCause, rollbackPlan, affectedSystems', () => {
  const issue = buildCompliantIssue({
    issueType: 'Incident',
    severity: 'CRITICAL',
    rollbackPlan: '',
    rootCause: '',
    affectedSystems: [],
  });
  const result = evaluateCompliance(issue, { now: FIXED_NOW });
  const fieldControl = result.controls.find((c) => c.id === 'MANDATORY_FIELDS_05');

  assert.ok(fieldControl.score < fieldControl.weight);
  assert.ok(result.findings.some((f) => f.code === 'MISSING_MANDATORY_FIELDS'));
});

test('9. normalizeJiraIssue parses raw Jira REST API v3 issue and remote links accurately', () => {
  const rawJira = {
    key: 'INC-404',
    fields: {
      summary: 'Database failover on EU-Central cluster',
      issuetype: { name: 'Incident' },
      priority: { name: 'Highest' },
      status: { name: 'Resolved' },
      reporter: { accountId: 'u-1' },
      assignee: { accountId: 'u-2' },
      customfield_approver: { accountId: 'u-3' },
      customfield_deployer: { accountId: 'u-4' },
      environment: 'eu-central-prod',
      riskLevel: 'Critical',
      rollbackPlan: 'Fail back to primary replica',
      rootCause: 'Storage controller firmware hang',
      components: [{ name: 'rds-primary' }],
      created: '2026-12-01T10:00:00.000Z',
      resolutiondate: '2026-12-01T11:15:00.000Z',
    },
  };
  const remoteLinks = [
    { object: { url: 'https://github.com/acme/infra/pull/91', title: 'PR #91 Fix' } },
    { object: { url: 'https://acme.atlassian.net/wiki/spaces/SRE/pages/1234/RCA', title: 'INC-404 RCA' } },
  ];

  const normalized = normalizeJiraIssue(rawJira, remoteLinks);
  const evaluation = evaluateCompliance(normalized, { now: FIXED_NOW });

  assert.equal(normalized.key, 'INC-404');
  assert.equal(evaluation.score, 100);
  assert.equal(evaluation.grade, 'PASS');
});

test('10. SHA-256 evidence digest is deterministic across key ordering and detects tampering', () => {
  const objA = { b: 2, a: 1, nested: { z: true, m: 'ok' } };
  const objB = { nested: { m: 'ok', z: true }, a: 1, b: 2 };

  assert.equal(canonicalStringify(objA), canonicalStringify(objB));
  const digestA = computeSha256Digest(objA);
  const digestB = computeSha256Digest(objB);

  assert.equal(digestA, digestB);
  assert.match(digestA, /^[a-f0-9]{64}$/);
  assert.equal(verifyEvidenceDigest(objA, digestA), true);
  assert.equal(verifyEvidenceDigest({ ...objA, b: 999 }, digestA), false);
});

test('11. generateEvidencePack emits valid, XML-escaped Confluence Storage Format XHTML with SHA-256 digest', () => {
  const evaluation = evaluateCompliance(
    buildCompliantIssue({
      summary: 'Patch <script>alert("xss")</script> & sanitize headers',
    }),
    { now: FIXED_NOW }
  );

  const pack = generateEvidencePack(evaluation, { spaceKey: 'SEC', generatedAt: FIXED_NOW });

  assert.equal(pack.algorithm, 'SHA-256');
  assert.equal(pack.spaceKey, 'SEC');
  assert.equal(verifyEvidenceDigest(pack.snapshot, pack.digest), true);
  assert.ok(pack.storageXhtml.includes('<ac:structured-macro ac:name="info">'));
  assert.ok(pack.storageXhtml.includes(pack.digest));
  assert.ok(!pack.storageXhtml.includes('<script>'));
  assert.ok(pack.storageXhtml.includes('&lt;script&gt;'));
});

test('12. Rovo Action handlers (scan, verify-sod, draft-audit-pack) wire Jira/Confluence/Storage end-to-end', async () => {
  const storageMap = new Map();
  let publishedPayload = null;
  let linkedRemote = null;

  const mockJira = {
    async getIssue(key) {
      return {
        key,
        fields: {
          summary: 'Deploy OAuth key rotation',
          issuetype: { name: 'Change Request' },
          priority: { name: 'High' },
          reporter: { accountId: 'rep-1' },
          assignee: { accountId: 'dev-2' },
          approver: { accountId: 'app-3' },
          deployer: { accountId: 'ops-4' },
          environment: 'production',
          riskLevel: 'Medium',
          rollbackPlan: 'Restore previous JWKS key set',
          created: '2026-12-01T10:00:00.000Z',
          resolutiondate: '2026-12-01T11:00:00.000Z',
        },
      };
    },
    async getRemoteLinks() {
      return [
        { object: { url: 'https://github.com/acme/auth/pull/77', title: 'PR #77' } },
        { object: { url: 'https://acme.atlassian.net/wiki/spaces/COMP/pages/555', title: 'Audit Record' } },
      ];
    },
    async addRemoteLink(key, link) {
      linkedRemote = { key, link };
      return { id: 1 };
    },
  };

  const mockConfluence = {
    async upsertPage(payload) {
      publishedPayload = payload;
      return {
        id: 'pg-9001',
        title: payload.title,
        spaceKey: payload.spaceKey,
        url: 'https://acme.atlassian.net/wiki/spaces/COMP/pages/pg-9001',
      };
    },
  };

  const mockStorage = {
    async get(k) {
      return storageMap.get(k);
    },
    async set(k, v) {
      storageMap.set(k, v);
    },
  };

  const handlers = createAuditTrailHandlers({
    jiraClient: mockJira,
    confluenceClient: mockConfluence,
    storageClient: mockStorage,
  });

  const scanRes = await handlers.scanIssueCompliance({ issueKey: 'CHG-204', now: FIXED_NOW });
  assert.equal(scanRes.grade, 'PASS');
  assert.equal(storageMap.get('audit:last:CHG-204').score, 100);

  const sodRes = await handlers.verifySodApprovals({ issueKey: 'CHG-204' });
  assert.equal(sodRes.compliant, true);

  const packRes = await handlers.draftAuditPack({
    issueKey: 'CHG-204',
    spaceKey: 'COMP',
    publish: true,
    now: FIXED_NOW,
  });
  assert.equal(packRes.published, true);
  assert.equal(publishedPayload.spaceKey, 'COMP');
  assert.equal(linkedRemote.key, 'CHG-204');
  assert.equal(storageMap.get('audit:evidence:CHG-204').digest, packRes.digest);
});

test('13. MCP Tool handler executes get_compliance_score, list_non_compliant_issues, and generate_evidence_digest', async () => {
  const issuesDb = {
    'FIN-1': {
      key: 'FIN-1',
      fields: {
        summary: 'Compliant ledger patch',
        issuetype: { name: 'Change Request' },
        priority: { name: 'Medium' },
        reporter: { accountId: 'a1' },
        assignee: { accountId: 'a2' },
        approver: { accountId: 'a3' },
        deployer: { accountId: 'a4' },
        environment: 'prod',
        created: '2026-12-01T08:00:00.000Z',
        resolutiondate: '2026-12-01T10:00:00.000Z',
      },
    },
    'FIN-2': {
      key: 'FIN-2',
      fields: {
        summary: 'Unapproved hotfix pushed directly',
        issuetype: { name: 'Change Request' },
        priority: { name: 'High' },
        reporter: { accountId: 'b1' },
        assignee: { accountId: 'b1' },
        approver: { accountId: 'b1' }, // SoD violation
        deployer: { accountId: 'b1' },
        environment: 'prod',
        created: '2026-12-01T08:00:00.000Z',
      },
    },
  };

  const linksDb = {
    'FIN-1': [
      { object: { url: 'https://github.com/acme/ledger/pull/10', title: 'PR #10' } },
      { object: { url: 'https://acme.atlassian.net/wiki/spaces/COMP/pages/10', title: 'RCA' } },
    ],
    'FIN-2': [],
  };

  const handlers = createAuditTrailHandlers({
    jiraClient: {
      async getIssue(key) {
        return issuesDb[key];
      },
      async getRemoteLinks(key) {
        return linksDb[key] || [];
      },
      async searchIssues() {
        return Object.values(issuesDb);
      },
    },
    confluenceClient: {
      async upsertPage() {
        return null;
      },
    },
    storageClient: {
      async get() {
        return null;
      },
      async set() {},
    },
  });

  const scoreResp = await handlers.handleMcpToolCall({
    toolName: 'get_compliance_score',
    args: { issueKey: 'FIN-1', now: FIXED_NOW },
  });
  assert.equal(scoreResp.ok, true);
  assert.equal(scoreResp.data.grade, 'PASS');

  const listResp = await handlers.handleMcpToolCall({
    toolName: 'list_non_compliant_issues',
    args: { projectKey: 'FIN', now: FIXED_NOW },
  });
  assert.equal(listResp.ok, true);
  assert.equal(listResp.data.scannedCount, 2);
  assert.equal(listResp.data.nonCompliantCount, 1);
  assert.equal(listResp.data.issues[0].issueKey, 'FIN-2');
  assert.equal(listResp.data.issues[0].grade, 'FAIL');

  const digestResp = await handlers.handleMcpToolCall({
    toolName: 'generate_evidence_digest',
    args: { issueKey: 'FIN-1', now: FIXED_NOW },
  });
  assert.equal(digestResp.ok, true);
  assert.match(digestResp.data.digest, /^[a-f0-9]{64}$/);

  const unknownResp = await handlers.handleMcpToolCall({
    toolName: 'nonexistent_tool',
    args: {},
  });
  assert.equal(unknownResp.ok, false);
  assert.match(unknownResp.error, /Unsupported MCP tool/);
});
