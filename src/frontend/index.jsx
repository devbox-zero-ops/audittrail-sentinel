import React, { useEffect, useState, useCallback } from 'react';
import ForgeReconciler, {
  Badge,
  Box,
  Button,
  Code,
  DynamicTable,
  Heading,
  Inline,
  Link,
  Lozenge,
  SectionMessage,
  Spinner,
  Stack,
  Text,
  useProductContext,
} from '@forge/react';
import { invoke } from '@forge/bridge';

function gradeAppearance(grade) {
  if (grade === 'PASS') return 'success';
  if (grade === 'WARN') return 'moved';
  return 'removed';
}

function findingAppearance(severity) {
  if (severity === 'CRITICAL') return 'removed';
  if (severity === 'HIGH') return 'moved';
  return 'default';
}

function AuditTrailSentinelApp() {
  const context = useProductContext();
  const issueKey = context?.extension?.issue?.key || null;

  const [loading, setLoading] = useState(true);
  const [publishing, setPublishing] = useState(false);
  const [evaluation, setEvaluation] = useState(null);
  const [lastEvidence, setLastEvidence] = useState(null);
  const [error, setError] = useState(null);

  const loadCompliance = useCallback(async () => {
    if (!issueKey) return;
    setLoading(true);
    setError(null);
    try {
      const res = await invoke('getIssueCompliance', { issueKey });
      setEvaluation(res.evaluation);
      setLastEvidence(res.lastEvidence || null);
    } catch (err) {
      setError(err?.message || 'Unable to compute compliance score for this issue.');
    } finally {
      setLoading(false);
    }
  }, [issueKey]);

  useEffect(() => {
    loadCompliance();
  }, [loadCompliance]);

  const handleGeneratePack = async () => {
    if (!issueKey) return;
    setPublishing(true);
    setError(null);
    try {
      const result = await invoke('generateEvidencePack', {
        issueKey,
        spaceKey: 'COMP',
        publish: true,
      });
      setLastEvidence({
        digest: result.digest,
        generatedAt: result.generatedAt,
        confluencePageUrl: result.confluencePage?.url || null,
        confluencePageId: result.confluencePage?.id || null,
      });
    } catch (err) {
      setError(err?.message || 'Failed to publish Confluence Audit Evidence Pack.');
    } finally {
      setPublishing(false);
    }
  };

  if (!issueKey) {
    return (
      <SectionMessage appearance="information" title="AuditTrail Sentinel">
        <Text>Open a Jira issue to inspect live SOC-2, ISO-27001, and HIPAA compliance readiness.</Text>
      </SectionMessage>
    );
  }

  if (loading) {
    return (
      <Inline space="space.100" alignBlock="center">
        <Spinner size="medium" />
        <Text>Evaluating compliance controls for {issueKey}...</Text>
      </Inline>
    );
  }

  const controlHead = {
    cells: [
      { key: 'id', content: 'Control' },
      { key: 'frameworks', content: 'Standards' },
      { key: 'score', content: 'Score' },
      { key: 'status', content: 'Status' },
    ],
  };

  const controlRows = (evaluation?.controls || []).map((ctrl) => ({
    key: ctrl.id,
    cells: [
      { key: 'id', content: `${ctrl.id} — ${ctrl.name}` },
      { key: 'frameworks', content: (ctrl.frameworks || []).join(', ') },
      { key: 'score', content: `${ctrl.score} / ${ctrl.weight}` },
      {
        key: 'status',
        content: <Lozenge appearance={gradeAppearance(ctrl.status)}>{ctrl.status}</Lozenge>,
      },
    ],
  }));

  return (
    <Stack space="space.200">
      <Inline spread="space-between" alignBlock="center">
        <Inline space="space.100" alignBlock="center">
          <Heading as="h3">Compliance Readiness</Heading>
          {evaluation && (
            <>
              <Badge appearance={evaluation.passed ? 'added' : 'removed'}>
                {evaluation.score} / {evaluation.maxScore}
              </Badge>
              <Lozenge appearance={gradeAppearance(evaluation.grade)} isBold>
                {evaluation.grade}
              </Lozenge>
            </>
          )}
        </Inline>
        <Inline space="space.100">
          <Button appearance="subtle" onClick={loadCompliance} isDisabled={loading || publishing}>
            Re-scan
          </Button>
          <Button appearance="primary" onClick={handleGeneratePack} isLoading={publishing}>
            Generate Confluence Evidence Pack
          </Button>
        </Inline>
      </Inline>

      {error && (
        <SectionMessage appearance="error" title="Compliance Action Error">
          <Text>{error}</Text>
        </SectionMessage>
      )}

      {evaluation && (
        <>
          <Inline space="space.100">
            {(evaluation.frameworks || []).map((fw) => (
              <Lozenge key={fw} appearance="inprogress">
                {fw}
              </Lozenge>
            ))}
          </Inline>

          <DynamicTable head={controlHead} rows={controlRows} />

          <Box>
            <Heading as="h4">Findings &amp; Remediation ({evaluation.findings.length})</Heading>
            {evaluation.findings.length === 0 ? (
              <SectionMessage appearance="success" title="Audit Gate Passed">
                <Text>All SOC-2, ISO-27001, and HIPAA controls satisfied for {evaluation.issueKey}.</Text>
              </SectionMessage>
            ) : (
              <Stack space="space.100">
                {evaluation.findings.map((finding) => (
                  <SectionMessage
                    key={`${finding.controlId}-${finding.code}`}
                    appearance={finding.severity === 'CRITICAL' ? 'error' : 'warning'}
                    title={`${finding.severity} · ${finding.controlId} (${finding.code})`}
                  >
                    <Text>{finding.message}</Text>
                    <Text>
                      <Lozenge appearance={findingAppearance(finding.severity)}>Action</Lozenge>{' '}
                      {finding.remediation}
                    </Text>
                  </SectionMessage>
                ))}
              </Stack>
            )}
          </Box>
        </>
      )}

      {lastEvidence && (
        <SectionMessage appearance="discovery" title="Latest Tamper-Evident Evidence Digest">
          <Stack space="space.050">
            <Text>
              SHA-256: <Code>{lastEvidence.digest}</Code>
            </Text>
            <Text>Generated (UTC): {lastEvidence.generatedAt}</Text>
            {lastEvidence.confluencePageUrl && (
              <Link href={lastEvidence.confluencePageUrl} openNewTab>
                Open Confluence Audit Evidence Pack
              </Link>
            )}
          </Stack>
        </SectionMessage>
      )}
    </Stack>
  );
}

ForgeReconciler.render(
  <React.StrictMode>
    <AuditTrailSentinelApp />
  </React.StrictMode>
);
