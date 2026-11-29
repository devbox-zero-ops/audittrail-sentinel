/**
 * AuditTrail Sentinel — Deterministic Compliance Scoring Engine
 * Evaluates Jira incidents & change requests against SOC-2, ISO-27001, and HIPAA controls.
 * Pure, dependency-free ES module for deterministic serverless & unit-test execution.
 */

export const SUPPORTED_FRAMEWORKS = Object.freeze(['SOC-2', 'ISO-27001', 'HIPAA']);

export const SLA_THRESHOLDS_HOURS = Object.freeze({
  CRITICAL: 4,
  HIGH: 24,
  MEDIUM: 72,
  LOW: 168,
});

export const CONTROL_CATALOG = Object.freeze({
  SOD_01: {
    id: 'SOD_01',
    name: 'Separation of Duties (SoD)',
    weight: 30,
    frameworks: {
      'SOC-2': 'CC8.1 / CC6.1',
      'ISO-27001': 'A.8.32 / A.5.3',
      HIPAA: '§164.312(a)(1)',
    },
    description:
      'Verifies independent approval and strict role separation across reporter, implementer, approver, and deployer.',
  },
  EVIDENCE_PR_02: {
    id: 'EVIDENCE_PR_02',
    name: 'Linked Change / PR Evidence',
    weight: 20,
    frameworks: {
      'SOC-2': 'CC8.1',
      'ISO-27001': 'A.8.32',
      HIPAA: '§164.312(b)',
    },
    description:
      'Verifies at least one traceable Pull Request, commit, or CI/CD artifact link documenting the code or config change.',
  },
  CONFLUENCE_RCA_03: {
    id: 'CONFLUENCE_RCA_03',
    name: 'Confluence RCA / Audit Record Link',
    weight: 20,
    frameworks: {
      'SOC-2': 'CC7.2 / CC7.4',
      'ISO-27001': 'A.5.24 / A.5.28',
      HIPAA: '§164.308(a)(6)',
    },
    description:
      'Verifies a linked Confluence Root Cause Analysis (RCA), postmortem, or compliance change record.',
  },
  SLA_04: {
    id: 'SLA_04',
    name: 'SLA Breach & Timeliness Check',
    weight: 15,
    frameworks: {
      'SOC-2': 'CC7.3',
      'ISO-27001': 'A.5.26',
      HIPAA: '§164.308(a)(6)(ii)',
    },
    description:
      'Verifies incident/change turnaround stays within severity-based SLA thresholds without unmitigated breaches.',
  },
  MANDATORY_FIELDS_05: {
    id: 'MANDATORY_FIELDS_05',
    name: 'Severity-Based Mandatory Audit Metadata',
    weight: 15,
    frameworks: {
      'SOC-2': 'CC6.8 / CC8.1',
      'ISO-27001': 'A.5.28 / A.8.32',
      HIPAA: '§164.312(b)',
    },
    description:
      'Verifies required risk, environment, rollback plan, and root-cause fields proportional to issue severity.',
  },
});

const PR_EVIDENCE_PATTERNS = [
  /github\.com\/.+\/(pull|commit|actions)/i,
  /gitlab\.com\/.+\/(merge_requests|commit|pipelines)/i,
  /bitbucket\.org\/.+\/(pull-requests|commits)/i,
  /\b(pr|pull[-_\s]?request|merge[-_\s]?request|commit|build[-_\s]?artifact)\b/i,
];

const CONFLUENCE_RCA_PATTERNS = [
  /atlassian\.net\/wiki\//i,
  /\/wiki\/spaces\//i,
  /confluence/i,
  /\b(rca|postmortem|post-mortem|root[-_\s]?cause|audit[-_\s]?evidence|change[-_\s]?record)\b/i,
];

/**
 * Extracts a canonical, lowercased actor identifier from a Jira user object or string.
 */
export function extractActorId(actor) {
  if (!actor) return null;
  if (typeof actor === 'string') {
    const trimmed = actor.trim();
    return trimmed ? trimmed.toLowerCase() : null;
  }
  if (typeof actor === 'object') {
    const raw =
      actor.accountId ||
      actor.emailAddress ||
      actor.email ||
      actor.id ||
      actor.name ||
      actor.displayName;
    if (typeof raw === 'string' && raw.trim()) {
      return raw.trim().toLowerCase();
    }
  }
  return null;
}

/**
 * Normalizes Jira priority / severity labels into CRITICAL | HIGH | MEDIUM | LOW.
 */
export function normalizeSeverity(rawSeverity) {
  const value = String(rawSeverity || 'MEDIUM').trim().toUpperCase();
  if (['CRITICAL', 'HIGHEST', 'BLOCKER', 'SEV1', 'SEV-1', 'P0', 'P1'].includes(value)) {
    return 'CRITICAL';
  }
  if (['HIGH', 'MAJOR', 'SEV2', 'SEV-2', 'P2'].includes(value)) {
    return 'HIGH';
  }
  if (['LOW', 'LOWEST', 'MINOR', 'TRIVIAL', 'SEV4', 'SEV-4', 'P4'].includes(value)) {
    return 'LOW';
  }
  return 'MEDIUM';
}

/**
 * Normalizes requested frameworks list to a validated subset of SUPPORTED_FRAMEWORKS.
 */
export function normalizeFrameworks(frameworks) {
  if (!frameworks) return [...SUPPORTED_FRAMEWORKS];
  const list = Array.isArray(frameworks)
    ? frameworks
    : String(frameworks)
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);

  const normalized = [];
  for (const item of list) {
    const upper = item.toUpperCase().replace(/\s+/g, '-');
    if (upper === 'SOC2' || upper === 'SOC-2') {
      if (!normalized.includes('SOC-2')) normalized.push('SOC-2');
    } else if (upper === 'ISO27001' || upper === 'ISO-27001') {
      if (!normalized.includes('ISO-27001')) normalized.push('ISO-27001');
    } else if (upper === 'HIPAA') {
      if (!normalized.includes('HIPAA')) normalized.push('HIPAA');
    }
  }
  return normalized.length > 0 ? normalized : [...SUPPORTED_FRAMEWORKS];
}

/**
 * Dedicated Separation of Duties (SoD) verifier.
 * Enforces reporter != approver != deployer (and assignee/implementer != approver).
 */
export function verifySeparationOfDuties(issue = {}) {
  const reporter = extractActorId(issue.reporter);
  const assignee = extractActorId(issue.assignee);
  const approver = extractActorId(issue.approver);
  const deployer = extractActorId(issue.deployer);

  const violations = [];

  if (!approver) {
    violations.push({
      code: 'SOD_MISSING_APPROVER',
      severity: 'CRITICAL',
      message: 'No independent approver is recorded on this issue.',
      remediation: 'Assign an independent approver (different from reporter, assignee, and deployer) and record approval.',
    });
  } else {
    if (reporter && approver === reporter) {
      violations.push({
        code: 'SOD_APPROVER_IS_REPORTER',
        severity: 'CRITICAL',
        message: `Self-approval violation: approver (${approver}) is the same user as reporter.`,
        remediation: 'Obtain approval from an independent peer or change manager who did not create the ticket.',
      });
    }
    if (assignee && approver === assignee) {
      violations.push({
        code: 'SOD_APPROVER_IS_IMPLEMENTER',
        severity: 'CRITICAL',
        message: `Self-approval violation: approver (${approver}) is the same user as assignee/implementer.`,
        remediation: 'Have an independent reviewer approve the change before production release.',
      });
    }
    if (deployer && approver === deployer) {
      violations.push({
        code: 'SOD_APPROVER_IS_DEPLOYER',
        severity: 'CRITICAL',
        message: `SoD violation: approver (${approver}) also executed the production deployment.`,
        remediation: 'Separate release approval from deployment execution via an independent operator or automated pipeline gate.',
      });
    }
  }

  if (reporter && deployer && reporter === deployer) {
    violations.push({
      code: 'SOD_REPORTER_IS_DEPLOYER',
      severity: 'HIGH',
      message: `Role overlap: reporter (${reporter}) is also recorded as deployer.`,
      remediation: 'Delegate deployment execution to a separate release operator or CI/CD service account.',
    });
  }

  const hasCritical = violations.some((v) => v.severity === 'CRITICAL');
  const compliant = violations.length === 0;

  return {
    compliant,
    hasCriticalViolation: hasCritical,
    actors: { reporter, assignee, approver, deployer },
    violations,
  };
}

function formatFrameworkRefs(controlDef, frameworks) {
  return frameworks
    .filter((fw) => controlDef.frameworks[fw])
    .map((fw) => `${fw} ${controlDef.frameworks[fw]}`);
}

function collectLinkStrings(items = []) {
  const out = [];
  for (const item of items) {
    if (!item) continue;
    if (typeof item === 'string') {
      out.push(item);
    } else if (typeof item === 'object') {
      const url = item.url || item.object?.url || '';
      const title = item.title || item.object?.title || item.name || '';
      const combined = `${title} ${url}`.trim();
      if (combined) out.push(combined);
    }
  }
  return out;
}

function evaluatePrEvidence(issue, frameworks) {
  const def = CONTROL_CATALOG.EVIDENCE_PR_02;
  const prCandidates = [
    ...collectLinkStrings(issue.linkedPullRequests),
    ...collectLinkStrings(issue.evidenceLinks),
    ...collectLinkStrings(issue.remoteLinks),
  ];

  const matchedLinks = prCandidates.filter((entry) =>
    PR_EVIDENCE_PATTERNS.some((pattern) => pattern.test(entry))
  );

  // Also accept explicit structured PR objects in linkedPullRequests even if URL is short
  const explicitPrCount = Array.isArray(issue.linkedPullRequests)
    ? issue.linkedPullRequests.filter(Boolean).length
    : 0;

  const evidenceCount = Math.max(matchedLinks.length, explicitPrCount);

  if (evidenceCount > 0) {
    return {
      control: {
        id: def.id,
        name: def.name,
        weight: def.weight,
        score: def.weight,
        status: 'PASS',
        frameworks: formatFrameworkRefs(def, frameworks),
        details: `${evidenceCount} verifiable PR/change evidence link(s) attached.`,
      },
      findings: [],
    };
  }

  return {
    control: {
      id: def.id,
      name: def.name,
      weight: def.weight,
      score: 0,
      status: 'FAIL',
      frameworks: formatFrameworkRefs(def, frameworks),
      details: 'No linked Pull Request, commit, or CI/CD change artifact found.',
    },
    findings: [
      {
        controlId: def.id,
        code: 'MISSING_PR_EVIDENCE',
        severity: 'HIGH',
        frameworks: formatFrameworkRefs(def, frameworks),
        message: 'No linked Pull Request, commit, or build artifact is attached to this issue.',
        remediation: 'Link the relevant GitHub/Bitbucket/GitLab Pull Request or CI deployment artifact to the Jira issue.',
      },
    ],
  };
}

function evaluateConfluenceRca(issue, frameworks) {
  const def = CONTROL_CATALOG.CONFLUENCE_RCA_03;
  const explicitPages = Array.isArray(issue.confluencePages)
    ? issue.confluencePages.filter(Boolean)
    : [];
  const remoteCandidates = collectLinkStrings(issue.remoteLinks);
  const matchedRemote = remoteCandidates.filter((entry) =>
    CONFLUENCE_RCA_PATTERNS.some((pattern) => pattern.test(entry))
  );

  const count = Math.max(explicitPages.length, matchedRemote.length);
  if (count > 0) {
    return {
      control: {
        id: def.id,
        name: def.name,
        weight: def.weight,
        score: def.weight,
        status: 'PASS',
        frameworks: formatFrameworkRefs(def, frameworks),
        details: `${count} linked Confluence RCA / compliance record page(s) verified.`,
      },
      findings: [],
    };
  }

  return {
    control: {
      id: def.id,
      name: def.name,
      weight: def.weight,
      score: 0,
      status: 'FAIL',
      frameworks: formatFrameworkRefs(def, frameworks),
      details: 'No linked Confluence RCA, postmortem, or compliance record page detected.',
    },
    findings: [
      {
        controlId: def.id,
        code: 'MISSING_CONFLUENCE_RCA',
        severity: 'HIGH',
        frameworks: formatFrameworkRefs(def, frameworks),
        message: 'No linked Confluence RCA or audit evidence page found for this issue.',
        remediation: 'Generate and link a Confluence Audit Evidence Pack or Postmortem RCA page.',
      },
    ],
  };
}

function evaluateSla(issue, severity, frameworks, nowMs) {
  const def = CONTROL_CATALOG.SLA_04;
  const thresholdHours =
    typeof issue.slaTargetHours === 'number' && issue.slaTargetHours > 0
      ? issue.slaTargetHours
      : SLA_THRESHOLDS_HOURS[severity] || SLA_THRESHOLDS_HOURS.MEDIUM;

  let elapsedHours = null;
  if (typeof issue.elapsedHours === 'number' && Number.isFinite(issue.elapsedHours)) {
    elapsedHours = Math.max(0, issue.elapsedHours);
  } else if (issue.createdAt) {
    const startMs = Date.parse(issue.createdAt);
    const endMs = issue.resolvedAt ? Date.parse(issue.resolvedAt) : nowMs;
    if (Number.isFinite(startMs) && Number.isFinite(endMs) && endMs >= startMs) {
      elapsedHours = Number(((endMs - startMs) / (1000 * 60 * 60)).toFixed(2));
    }
  }

  const breached =
    issue.slaBreached === true ||
    (elapsedHours !== null && elapsedHours > thresholdHours);

  if (breached) {
    const elapsedText =
      elapsedHours !== null ? `${elapsedHours}h elapsed vs ${thresholdHours}h SLA` : 'SLA breach flag recorded';
    return {
      control: {
        id: def.id,
        name: def.name,
        weight: def.weight,
        score: 0,
        status: 'FAIL',
        frameworks: formatFrameworkRefs(def, frameworks),
        details: `SLA breached (${elapsedText}).`,
      },
      findings: [
        {
          controlId: def.id,
          code: 'SLA_BREACHED',
          severity: severity === 'CRITICAL' ? 'CRITICAL' : 'HIGH',
          frameworks: formatFrameworkRefs(def, frameworks),
          message: `SLA threshold exceeded for ${severity} issue (${elapsedText}).`,
          remediation: 'Document the SLA breach exception, executive acknowledgment, and corrective timeline in the RCA.',
        },
      ],
    };
  }

  const approaching =
    !issue.resolvedAt &&
    elapsedHours !== null &&
    elapsedHours >= thresholdHours * 0.8;

  if (approaching) {
    return {
      control: {
        id: def.id,
        name: def.name,
        weight: def.weight,
        score: Math.round(def.weight * 0.67),
        status: 'WARN',
        frameworks: formatFrameworkRefs(def, frameworks),
        details: `Approaching SLA limit (${elapsedHours}h / ${thresholdHours}h).`,
      },
      findings: [
        {
          controlId: def.id,
          code: 'SLA_AT_RISK',
          severity: 'MEDIUM',
          frameworks: formatFrameworkRefs(def, frameworks),
          message: `Issue is at ${Math.round((elapsedHours / thresholdHours) * 100)}% of its ${thresholdHours}h SLA window.`,
          remediation: 'Escalate resolution or document mitigation progress before the SLA threshold expires.',
        },
      ],
    };
  }

  return {
    control: {
      id: def.id,
      name: def.name,
      weight: def.weight,
      score: def.weight,
      status: 'PASS',
      frameworks: formatFrameworkRefs(def, frameworks),
      details:
        elapsedHours !== null
          ? `Within SLA (${elapsedHours}h / ${thresholdHours}h).`
          : `Within SLA (target ${thresholdHours}h).`,
    },
    findings: [],
  };
}

function hasFieldValue(val) {
  if (val === null || val === undefined) return false;
  if (typeof val === 'string') return val.trim().length > 0;
  if (Array.isArray(val)) return val.length > 0;
  if (typeof val === 'object') return Object.keys(val).length > 0;
  return true;
}

function evaluateMandatoryFields(issue, severity, frameworks) {
  const def = CONTROL_CATALOG.MANDATORY_FIELDS_05;
  const issueType = String(issue.issueType || 'Incident').toLowerCase();
  const isIncident =
    issueType.includes('incident') ||
    issueType.includes('bug') ||
    issueType.includes('outage') ||
    issueType.includes('problem');

  const required = [
    { key: 'summary', label: 'Issue Summary' },
    { key: 'environment', label: 'Target Environment' },
  ];

  if (severity === 'HIGH' || severity === 'CRITICAL') {
    required.push({ key: 'riskLevel', label: 'Risk / Impact Assessment' });
    required.push({ key: 'rollbackPlan', label: 'Rollback / Recovery Plan' });
    if (isIncident) {
      required.push({ key: 'rootCause', label: 'Root Cause Summary' });
    }
  }

  if (severity === 'CRITICAL') {
    required.push({ key: 'affectedSystems', label: 'Affected Systems / Services' });
  }

  const missing = required.filter((field) => !hasFieldValue(issue[field.key]));
  const presentCount = required.length - missing.length;
  const score = Math.round((def.weight * presentCount) / required.length);

  if (missing.length === 0) {
    return {
      control: {
        id: def.id,
        name: def.name,
        weight: def.weight,
        score: def.weight,
        status: 'PASS',
        frameworks: formatFrameworkRefs(def, frameworks),
        details: `All ${required.length} mandatory ${severity} audit fields are populated.`,
      },
      findings: [],
    };
  }

  const missingLabels = missing.map((m) => m.label).join(', ');
  return {
    control: {
      id: def.id,
      name: def.name,
      weight: def.weight,
      score,
      status: score === 0 ? 'FAIL' : 'WARN',
      frameworks: formatFrameworkRefs(def, frameworks),
      details: `Missing ${missing.length}/${required.length} mandatory field(s): ${missingLabels}.`,
    },
    findings: [
      {
        controlId: def.id,
        code: 'MISSING_MANDATORY_FIELDS',
        severity: severity === 'CRITICAL' ? 'HIGH' : 'MEDIUM',
        frameworks: formatFrameworkRefs(def, frameworks),
        message: `Missing required ${severity} compliance fields: ${missingLabels}.`,
        remediation: `Populate the missing Jira fields (${missing.map((m) => m.key).join(', ')}) before closing or deploying.`,
      },
    ],
  };
}

/**
 * Evaluates a normalized Jira issue against all SOC-2 / ISO-27001 / HIPAA controls.
 *
 * @param {object} issue - Normalized Jira issue payload
 * @param {object} [options] - Optional evaluation settings ({ frameworks, now })
 * @returns {object} Deterministic compliance evaluation result
 */
export function evaluateCompliance(issue = {}, options = {}) {
  const frameworks = normalizeFrameworks(options.frameworks || issue.frameworks);
  const nowIso = options.now ? new Date(options.now).toISOString() : new Date().toISOString();
  const nowMs = Date.parse(nowIso);
  const severity = normalizeSeverity(issue.severity || issue.priority);
  const issueKey = String(issue.key || issue.issueKey || 'UNKNOWN').trim();
  const issueType = String(issue.issueType || 'Change Request').trim();

  // 1. Separation of Duties (30 pts)
  const sodDef = CONTROL_CATALOG.SOD_01;
  const sodResult = verifySeparationOfDuties(issue);
  let sodScore = sodDef.weight;
  let sodStatus = 'PASS';
  if (sodResult.hasCriticalViolation) {
    sodScore = 0;
    sodStatus = 'FAIL';
  } else if (!sodResult.compliant) {
    sodScore = Math.max(0, sodDef.weight - 10 * sodResult.violations.length);
    sodStatus = 'WARN';
  }

  const sodControl = {
    id: sodDef.id,
    name: sodDef.name,
    weight: sodDef.weight,
    score: sodScore,
    status: sodStatus,
    frameworks: formatFrameworkRefs(sodDef, frameworks),
    details: sodResult.compliant
      ? 'Independent approver verified with zero role overlap.'
      : sodResult.violations.map((v) => v.message).join(' '),
  };

  const sodFindings = sodResult.violations.map((v) => ({
    controlId: sodDef.id,
    code: v.code,
    severity: v.severity,
    frameworks: formatFrameworkRefs(sodDef, frameworks),
    message: v.message,
    remediation: v.remediation,
  }));

  // 2. Linked PR / Change Evidence (20 pts)
  const prEval = evaluatePrEvidence(issue, frameworks);

  // 3. Confluence RCA / Audit Record Link (20 pts)
  const rcaEval = evaluateConfluenceRca(issue, frameworks);

  // 4. SLA Breach Check (15 pts)
  const slaEval = evaluateSla(issue, severity, frameworks, nowMs);

  // 5. Severity-Based Mandatory Fields (15 pts)
  const fieldsEval = evaluateMandatoryFields(issue, severity, frameworks);

  const controls = [
    sodControl,
    prEval.control,
    rcaEval.control,
    slaEval.control,
    fieldsEval.control,
  ];

  const findings = [
    ...sodFindings,
    ...prEval.findings,
    ...rcaEval.findings,
    ...slaEval.findings,
    ...fieldsEval.findings,
  ];

  const score = controls.reduce((acc, ctrl) => acc + ctrl.score, 0);
  const maxScore = controls.reduce((acc, ctrl) => acc + ctrl.weight, 0);
  const criticalCount = findings.filter((f) => f.severity === 'CRITICAL').length;

  let grade = 'PASS';
  if (criticalCount > 0 || score < 60) {
    grade = 'FAIL';
  } else if (score < 85) {
    grade = 'WARN';
  }

  const remediationChecklist = findings.map((f, idx) => ({
    step: idx + 1,
    controlId: f.controlId,
    priority: f.severity,
    action: f.remediation,
  }));

  return {
    issueKey,
    issueType,
    summary: issue.summary || '',
    severity,
    frameworks,
    score,
    maxScore,
    grade,
    passed: grade === 'PASS',
    criticalFindingsCount: criticalCount,
    actors: sodResult.actors,
    controls,
    findings,
    remediationChecklist,
    evaluatedAt: nowIso,
  };
}

/**
 * Normalizes a raw Jira REST API v3 issue JSON + optional remoteLinks into the engine input shape.
 */
export function normalizeJiraIssue(rawIssue = {}, remoteLinks = []) {
  const fields = rawIssue.fields || {};
  const labels = Array.isArray(fields.labels) ? fields.labels : [];

  // Support standard Jira custom field conventions or pre-mapped audit metadata
  const approver =
    fields.approver ||
    fields.customfield_approver ||
    (Array.isArray(fields.customfield_10050) ? fields.customfield_10050[0] : fields.customfield_10050) ||
    null;
  const deployer = fields.deployer || fields.customfield_deployer || null;
  const environment =
    fields.environment ||
    fields.customfield_environment ||
    (labels.find((l) => /^env[:_-]/i.test(l)) || null);
  const riskLevel =
    fields.riskLevel ||
    fields.customfield_risk_level ||
    fields.impact ||
    null;
  const rollbackPlan = fields.rollbackPlan || fields.customfield_rollback_plan || null;
  const rootCause = fields.rootCause || fields.customfield_root_cause || null;
  const affectedSystems =
    fields.affectedSystems ||
    fields.components?.map((c) => c.name).filter(Boolean) ||
    [];

  const normalizedRemoteLinks = Array.isArray(remoteLinks) ? remoteLinks : [];
  const confluencePages = normalizedRemoteLinks.filter((link) => {
    const url = link?.object?.url || link?.url || '';
    return /atlassian\.net\/wiki|\/wiki\/spaces\/|confluence/i.test(url);
  });

  const linkedPullRequests = normalizedRemoteLinks.filter((link) => {
    const url = link?.object?.url || link?.url || '';
    return PR_EVIDENCE_PATTERNS.some((p) => p.test(url));
  });

  return {
    key: rawIssue.key || 'UNKNOWN',
    summary: fields.summary || '',
    issueType: fields.issuetype?.name || 'Change Request',
    priority: fields.priority?.name || 'Medium',
    severity: fields.severity?.value || fields.priority?.name || 'Medium',
    status: fields.status?.name || 'Open',
    reporter: fields.reporter || null,
    assignee: fields.assignee || null,
    approver,
    deployer,
    environment,
    riskLevel,
    rollbackPlan,
    rootCause,
    affectedSystems,
    createdAt: fields.created || null,
    resolvedAt: fields.resolutiondate || null,
    slaBreached: Boolean(fields.slaBreached),
    remoteLinks: normalizedRemoteLinks,
    confluencePages,
    linkedPullRequests,
    labels,
  };
}
