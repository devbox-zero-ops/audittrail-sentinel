/**
 * AuditTrail Sentinel — Atlassian Forge Entrypoint
 * Wires Jira REST API, Confluence REST API, and Forge Storage to the compliance core.
 */

import api, { route, storage } from '@forge/api';
import Resolver from '@forge/resolver';
import { createAuditTrailHandlers } from './core/actionHandlers.mjs';

const forgeJiraClient = {
  async getIssue(issueKey) {
    const res = await api.asApp().requestJira(route`/rest/api/3/issue/${issueKey}`, {
      headers: { Accept: 'application/json' },
    });
    if (!res.ok) {
      throw new Error(`Jira getIssue(${issueKey}) failed with HTTP ${res.status}`);
    }
    return res.json();
  },

  async getRemoteLinks(issueKey) {
    const res = await api.asApp().requestJira(route`/rest/api/3/issue/${issueKey}/remotelink`, {
      headers: { Accept: 'application/json' },
    });
    if (!res.ok) return [];
    return res.json();
  },

  async searchIssues(jql, maxResults = 25) {
    const res = await api.asApp().requestJira(
      route`/rest/api/3/search/jql?jql=${jql}&maxResults=${maxResults}`,
      {
        headers: { Accept: 'application/json' },
      }
    );
    if (!res.ok) {
      throw new Error(`Jira searchIssues failed with HTTP ${res.status}`);
    }
    const payload = await res.json();
    return Array.isArray(payload.issues) ? payload.issues : [];
  },

  async addRemoteLink(issueKey, { url, title }) {
    const res = await api.asApp().requestJira(route`/rest/api/3/issue/${issueKey}/remotelink`, {
      method: 'POST',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        object: {
          url,
          title,
        },
      }),
    });
    if (!res.ok) {
      throw new Error(`Jira addRemoteLink(${issueKey}) failed with HTTP ${res.status}`);
    }
    return res.json();
  },
};

const forgeConfluenceClient = {
  async upsertPage({ spaceKey, title, storageXhtml }) {
    // Resolve space ID via Confluence v2 API
    const spaceRes = await api
      .asApp()
      .requestConfluence(route`/wiki/api/v2/spaces?keys=${spaceKey}&limit=1`, {
        headers: { Accept: 'application/json' },
      });
    if (!spaceRes.ok) {
      throw new Error(`Confluence space lookup (${spaceKey}) failed with HTTP ${spaceRes.status}`);
    }
    const spaceData = await spaceRes.json();
    const space = spaceData.results?.[0];
    if (!space?.id) {
      throw new Error(`Confluence space "${spaceKey}" was not found or is inaccessible.`);
    }

    // Create compliance evidence record page
    const createRes = await api.asApp().requestConfluence(route`/wiki/api/v2/pages`, {
      method: 'POST',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        spaceId: space.id,
        status: 'current',
        title,
        body: {
          representation: 'storage',
          value: storageXhtml,
        },
      }),
    });

    if (!createRes.ok) {
      throw new Error(`Confluence createPage failed with HTTP ${createRes.status}`);
    }
    const page = await createRes.json();
    const webui = page._links?.webui || '';
    const base = page._links?.base || '';
    return {
      id: page.id,
      title: page.title,
      spaceKey,
      url: base && webui ? `${base}${webui}` : webui || null,
    };
  },
};

const forgeStorageClient = {
  async get(key) {
    return storage.get(key);
  },
  async set(key, value) {
    return storage.set(key, value);
  },
};

const handlers = createAuditTrailHandlers({
  jiraClient: forgeJiraClient,
  confluenceClient: forgeConfluenceClient,
  storageClient: forgeStorageClient,
});

// 1. Forge UI Kit Resolver (Jira Issue Panel & Confluence Macro)
const resolver = new Resolver();

resolver.define('getIssueCompliance', async ({ payload, context }) => {
  const issueKey = payload?.issueKey || context?.extension?.issue?.key;
  const evaluation = await handlers.scanIssueCompliance({
    issueKey,
    frameworks: payload?.frameworks,
  });
  const lastEvidence = await forgeStorageClient.get(`audit:evidence:${evaluation.issueKey}`).catch(() => null);
  return {
    evaluation,
    lastEvidence,
  };
});

resolver.define('generateEvidencePack', async ({ payload, context }) => {
  const issueKey = payload?.issueKey || context?.extension?.issue?.key;
  return handlers.draftAuditPack({
    issueKey,
    spaceKey: payload?.spaceKey || 'COMP',
    publish: payload?.publish !== false,
    frameworks: payload?.frameworks,
  });
});

export const handler = resolver.getDefinitions();

// 2. Rovo Agent Actions
export async function scanIssueComplianceAction(payload) {
  try {
    return await handlers.scanIssueCompliance({
      issueKey: payload?.issueKey,
      frameworks: payload?.frameworks,
    });
  } catch (err) {
    return { error: err.message };
  }
}

export async function draftAuditPackAction(payload) {
  try {
    return await handlers.draftAuditPack({
      issueKey: payload?.issueKey,
      spaceKey: payload?.spaceKey || 'COMP',
      publish: Boolean(payload?.publish),
      frameworks: payload?.frameworks,
    });
  } catch (err) {
    return { error: err.message };
  }
}

export async function verifySodApprovalsAction(payload) {
  try {
    return await handlers.verifySodApprovals({
      issueKey: payload?.issueKey,
    });
  } catch (err) {
    return { error: err.message };
  }
}

// 3. Atlassian MCP Tool Handler (rovo:mcp)
export async function mcpToolHandler(request) {
  try {
    const toolName = request?.toolName || request?.name || request?.params?.name;
    const args = request?.arguments || request?.args || request?.params?.arguments || {};
    return await handlers.handleMcpToolCall({ toolName, args });
  } catch (err) {
    return {
      ok: false,
      error: err.message,
    };
  }
}
