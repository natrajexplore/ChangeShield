import React, { useEffect, useState } from 'react';
import ForgeReconciler, {
  Box,
  Button,
  CodeBlock,
  DynamicTable,
  Heading,
  Inline,
  Lozenge,
  SectionMessage,
  Spinner,
  Stack,
  Strong,
  Text,
  TextArea,
} from '@forge/react';
import { invoke } from '@forge/bridge';

const LEVEL_APPEARANCE = { Low: 'success', Medium: 'moved', High: 'removed', Critical: 'removed' };
const SEVERITY_APPEARANCE = { critical: 'removed', high: 'removed', medium: 'moved', low: 'default', info: 'new' };

const head = {
  cells: [
    { key: 'sev', content: 'Severity', isSortable: false },
    { key: 'rule', content: 'Rule' },
    { key: 'finding', content: 'Finding' },
    { key: 'fix', content: 'Fix' },
  ],
};

function FindingsTable({ findings }) {
  const rows = findings.map((f, i) => ({
    key: `f-${i}`,
    cells: [
      { key: 'sev', content: <Lozenge appearance={SEVERITY_APPEARANCE[f.severity]}>{f.severity}</Lozenge> },
      { key: 'rule', content: f.ruleId || 'ticket' },
      { key: 'finding', content: <Text><Strong>{f.title}.</Strong> {f.detail}</Text> },
      { key: 'fix', content: f.fix },
    ],
  }));
  return <DynamicTable head={head} rows={rows} rowsPerPage={8} />;
}

function App() {
  const [review, setReview] = useState(null);
  const [last, setLast] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const [note, setNote] = useState('');
  const [posted, setPosted] = useState(false);

  useEffect(() => {
    // Only a real saved review counts: an unreviewed ticket can come back as an
    // empty object, which used to render "Last posted review: on Invalid Date".
    invoke('getLastReview')
      .then((v) => setLast(v && v.level && v.reviewedAt && !Number.isNaN(Date.parse(v.reviewedAt)) ? v : null))
      .catch(() => setLast(null));
  }, []);

  const run = async () => {
    setBusy(true);
    setError(null);
    setPosted(false);
    const res = await invoke('analyze');
    if (res && res.error) setError(res.error);
    else setReview(res);
    setBusy(false);
  };

  const post = async () => {
    setBusy(true);
    setError(null);
    const res = await invoke('post', { note });
    if (res && res.error) setError(res.error);
    else {
      setPosted(true);
      setReview(res.review);
      setLast({ level: res.review.level, score: res.review.score, reviewedAt: res.review.reviewedAt });
    }
    setBusy(false);
  };

  return (
    <Stack space="space.200">
      {last && !review && (
        <Text>
          Last posted review: <Lozenge appearance={LEVEL_APPEARANCE[last.level]}>{last.level} {last.score}</Lozenge>{' '}
          on {new Date(last.reviewedAt).toLocaleString()}
        </Text>
      )}

      <Inline space="space.100" alignBlock="center">
        <Button appearance="primary" onClick={run} isDisabled={busy}>
          {review ? 'Re-run review' : 'Run ChangeShield review'}
        </Button>
        {busy && <Spinner size="small" />}
      </Inline>

      {error && <SectionMessage appearance="error"><Text>{error}</Text></SectionMessage>}

      {review && (
        <Stack space="space.200">
          <SectionMessage
            appearance={review.level === 'Low' ? 'success' : review.level === 'Medium' ? 'warning' : 'error'}
            title={`${review.level} risk Â· ${review.score}/100`}
          >
            <Text>{review.recommendation}</Text>
            <Text>
              {review.rules.length} rule(s) parsed Â· {review.findings.length} finding(s) Â· Policy: {review.policySource}
            </Text>
          </SectionMessage>

          {review.findings.length > 0 && <FindingsTable findings={review.findings} />}

          {review.relatedIncidents && review.relatedIncidents.length > 0 && (
            <Box>
              <Heading as="h4">Related incidents</Heading>
              {review.relatedIncidents.map((i) => (
                <Text key={i.key}><Strong>{i.key}</Strong> {i.summary} ({i.status})</Text>
              ))}
            </Box>
          )}

          {review.rollback && (
            <Box>
              <Heading as="h4">Rollback plan</Heading>
              <CodeBlock language="shell" text={review.rollback} />
            </Box>
          )}

          <TextArea
            placeholder="Optional reviewer note for the CAB comment"
            value={note}
            onChange={(e) => setNote(e.target.value)}
          />
          <Inline space="space.100">
            <Button onClick={post} isDisabled={busy || posted}>
              {posted ? 'Posted to ticket' : 'Post CAB review to ticket'}
            </Button>
          </Inline>
        </Stack>
      )}
    </Stack>
  );
}

ForgeReconciler.render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
);
