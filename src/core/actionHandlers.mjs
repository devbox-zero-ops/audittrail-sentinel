/**
 * AuditTrail Sentinel — Dependency-Injected Action, Panel & MCP Handlers
 * Keeps all Jira/Confluence/Storage orchestration cleanly testable without Forge runtime globals.
 */

import {
  evaluateCompliance,
  normalizeJiraIssue,
  verifySeparationOfDuties,
} from './complianceEngine.mjs';
import { generateEvidencePack } from './evidencePack.mjs';

const ISSUE_KEY_PATTERN = /^[A-Z][A-Z0-9_]+-\d+$/i;

function assertValidIssueKey(issueKey) {
  const key = String(issueKey || '').trim().toUpperCase();
  if (!ISSUE_KEY_PATTERN.test(key)) {
    throw new Error(`Invalid Jira issue key: "${issueKey}". Expected format like INC-101 or CHG-42.`);
  }
  return key;
}

/**
 * Factory creating all AuditTrail Sentinel handlers with injected Atlassian clients.
 *
 * @param {object} deps
 * @param {object} deps.jiraClient - { getIssue(key), getRemoteLinks(key), searchIssues(jql, maxResults), addRemoteLink?(key, link) }
 * @param {object} deps.confluenceClient - { upsertPage({ spaceKey, title, storageXhtml }) }
 * @param {object} deps.storageClient - { get(key), set(key, value) }
 */
export function createAuditTrailHandlers({ jiraClient, confluenceClient, storageClient }) {
  async function loadNormalizedIssue(issueKey) {
    const key = assertValidIssueKey(issueKey);
    const [rawIssue, remoteLinks] = await Promise.all([
      jiraClient.getIssue(key),
      jiraClient.getRemoteLinks ? jiraClient.getRemoteLinks(key).catch(() => []) : Promise.resolve([]),
    ]);
    return normalizeJiraIssue(rawIssue, remoteLinks);
  }

  /**
   * Rovo Action: scan-issue-compliance
   * Also used by Jira Issue Panel & MCP get_compliance_score.
   */
  async function scanIssueCompliance({ issueKey, frameworks, now } = {}) {
    const normalized = await loadNormalizedIssue(issueKey);
    const evaluation = evaluateCompliance(normalized, { frameworks, now });

    if (storageClient?.set) {
      await storageClient.set(`audit:last:${evaluation.issueKey}`, {
        score: evaluation.score,
        grade: evaluation.grade,
        evaluatedAt: evaluation.evaluatedAt,
        findingsCount: evaluation.findings.length,
      });
    }

    return evaluation;
  }

  /**
   * Rovo Action: verify-sod-approvals
   */
  async function verifySodApprovals({ issueKey } = {}) {
    const normalized = await loadNormalizedIssue(issueKey);
    const sod = verifySeparationOfDuties(normalized);
    return {
      issueKey: normalized.key,
      issueType: normalized.issueType,
      summary: normalized.summary,
      ...sod,
    };
  }

  /**
   * Rovo Action & Issue Panel action: draft-audit-pack
   */
  async function draftAuditPack({ issueKey, spaceKey = 'COMP', publish = false, frameworks, now } = {}) {
    const normalized = await loadNormalizedIssue(issueKey);
    const evaluation = evaluateCompliance(normalized, { frameworks, now });
    const pack = generateEvidencePack(evaluation, { spaceKey, generatedAt: now });

    let confluencePage = null;
    if (publish && confluenceClient?.upsertPage) {
      confluencePage = await confluenceClient.upsertPage({
        spaceKey: pack.spaceKey,
        title: pack.title,
        storageXhtml: pack.storageXhtml,
      });

      if (confluencePage?.url && jiraClient?.addRemoteLink) {
        await jiraClient
          .addRemoteLink(pack.issueKey, {
            url: confluencePage.url,
            title: pack.title,
          })
          .catch(() => null);
      }
    }

    if (storageClient?.set) {
      await storageClient.set(`audit:evidence:${pack.issueKey}`, {
        digest: pack.digest,
        generatedAt: pack.generatedAt,
        score: evaluation.score,
        grade: evaluation.grade,
        confluencePageUrl: confluencePage?.url || null,
        confluencePageId: confluencePage?.id || null,
      });
    }

    return {
      issueKey: pack.issueKey,
      title: pack.title,
      spaceKey: pack.spaceKey,
      score: evaluation.score,
      grade: evaluation.grade,
      digest: pack.digest,
      algorithm: pack.algorithm,
      generatedAt: pack.generatedAt,
      published: Boolean(confluencePage),
      confluencePage,
      storageXhtml: pack.storageXhtml,
      snapshot: pack.snapshot,
    };
  }

  /**
   * MCP Tool Router: supports get_compliance_score, list_non_compliant_issues, generate_evidence_digest.
   */
  async function handleMcpToolCall({ toolName, arguments: rawArgs = {}, args } = {}) {
    const toolArgs = args || rawArgs || {};

    switch (toolName) {
      case 'get_compliance_score': {
        const result = await scanIssueCompliance({
          issueKey: toolArgs.issueKey,
          frameworks: toolArgs.frameworks,
          now: toolArgs.now,
        });
        return {
          ok: true,
          tool: 'get_compliance_score',
          data: result,
        };
      }

      case 'list_non_compliant_issues': {
        const projectKey = toolArgs.projectKey ? String(toolArgs.projectKey).trim().toUpperCase() : null;
        const jql =
          toolArgs.jql ||
          (projectKey
            ? `project = "${projectKey}" ORDER BY updated DESC`
            : 'ORDER BY updated DESC');
        const maxResults = Math.min(Math.max(Number(toolArgs.maxResults) || 25, 1), 100);
        const rawIssues = await jiraClient.searchIssues(jql, maxResults);

        const evaluated = [];
        for (const raw of rawIssues) {
          const links = jiraClient.getRemoteLinks
            ? await jiraClient.getRemoteLinks(raw.key).catch(() => [])
            : [];
          const normalized = normalizeJiraIssue(raw, links);
          const result = evaluateCompliance(normalized, {
            frameworks: toolArgs.frameworks,
            now: toolArgs.now,
          });
          if (!result.passed) {
            evaluated.push({
              issueKey: result.issueKey,
              summary: result.summary,
              severity: result.severity,
              score: result.score,
              grade: result.grade,
              criticalFindingsCount: result.criticalFindingsCount,
              topFinding: result.findings[0]?.message || null,
            });
          }
        }

        return {
          ok: true,
          tool: 'list_non_compliant_issues',
          data: {
            jql,
            scannedCount: rawIssues.length,
            nonCompliantCount: evaluated.length,
            issues: evaluated,
          },
        };
      }

      case 'generate_evidence_digest': {
        const pack = await draftAuditPack({
          issueKey: toolArgs.issueKey,
          spaceKey: toolArgs.spaceKey || 'COMP',
          publish: Boolean(toolArgs.publish),
          frameworks: toolArgs.frameworks,
          now: toolArgs.now,
        });
        return {
          ok: true,
          tool: 'generate_evidence_digest',
          data: {
            issueKey: pack.issueKey,
            score: pack.score,
            grade: pack.grade,
            algorithm: pack.algorithm,
            digest: pack.digest,
            generatedAt: pack.generatedAt,
            published: pack.published,
            confluencePage: pack.confluencePage,
          },
        };
      }

      default:
        return {
          ok: false,
          error: `Unsupported MCP tool: "${toolName}". Supported tools: get_compliance_score, list_non_compliant_issues, generate_evidence_digest.`,
        };
    }
  }

  return {
    scanIssueCompliance,
    verifySodApprovals,
    draftAuditPack,
    handleMcpToolCall,
  };
}
