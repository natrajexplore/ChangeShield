/**
 * ChangeShield entry points.
 *  - analyzeChangeRequest / analyzeRuleText / postCabReview: Rovo actions, also exposed as MCP tools
 *  - resolverHandler: backend for the Jira issue panel (UI Kit)
 */
import Resolver from '@forge/resolver';
import * as atlassian from './atlassian';
import { reviewIssue, reviewPastedRules, forAgent, toAdf, toProperty } from './review';

const ISSUE_KEY_RE = /^[A-Z][A-Z0-9_]+-\d+$/;

/** Rovo passes the current issue in payload.context when the agent is opened on a ticket. */
function resolveIssueKey(payload) {
  const fromInput = payload && payload.issueKey ? String(payload.issueKey).trim().toUpperCase() : null;
  const fromContext = payload && payload.context && payload.context.jira ? payload.context.jira.issueKey : null;
  const key = fromInput || fromContext;
  if (!key || !ISSUE_KEY_RE.test(key)) {
    throw new Error(`"${key || ''}" is not a valid Jira issue key (expected something like ITSM-42).`);
  }
  return key;
}

const deps = {
  getIssue: atlassian.getIssue,
  getPolicyPage: atlassian.getPolicyPage,
  findRelatedIncidents: atlassian.findRelatedIncidents,
};

const fail = (error) => ({ error: error.message || String(error) });

export async function analyzeChangeRequest(payload) {
  try {
    const review = await reviewIssue(resolveIssueKey(payload), deps);
    return forAgent(review);
  } catch (e) {
    console.error('analyzeChangeRequest failed', e);
    return fail(e);
  }
}

export async function analyzeRuleText(payload) {
  try {
    const text = payload && payload.ruleText ? String(payload.ruleText) : '';
    if (!text.trim()) return fail(new Error('ruleText is empty. Paste one firewall rule per line.'));
    if (text.length > 20000) return fail(new Error('ruleText is longer than 20,000 characters. Split it up.'));
    return forAgent(await reviewPastedRules(text, deps));
  } catch (e) {
    console.error('analyzeRuleText failed', e);
    return fail(e);
  }
}

async function postReview(issueKey, reviewerNote) {
  const review = await reviewIssue(issueKey, deps);
  await atlassian.addComment(issueKey, toAdf(review, reviewerNote));
  await atlassian.saveReviewProperty(issueKey, toProperty(review));
  return review;
}

export async function postCabReview(payload) {
  try {
    const issueKey = resolveIssueKey(payload);
    const note = payload && payload.reviewerNote ? String(payload.reviewerNote).slice(0, 1000) : null;
    const review = await postReview(issueKey, note);
    return { posted: true, issueKey, verdict: `${review.level} risk (score ${review.score}/100): ${review.recommendation}` };
  } catch (e) {
    console.error('postCabReview failed', e);
    return fail(e);
  }
}

// ---------- Issue panel resolver ----------
const resolver = new Resolver();

const panelIssueKey = (context) => context && context.extension && context.extension.issue
  ? context.extension.issue.key
  : null;

resolver.define('getLastReview', async ({ context }) => {
  const key = panelIssueKey(context);
  return key ? atlassian.getReviewProperty(key) : null;
});

resolver.define('analyze', async ({ context }) => {
  try {
    return await reviewIssue(panelIssueKey(context), deps);
  } catch (e) {
    return fail(e);
  }
});

resolver.define('post', async ({ payload, context }) => {
  try {
    const review = await postReview(panelIssueKey(context), payload && payload.note ? String(payload.note).slice(0, 1000) : null);
    return { posted: true, review };
  } catch (e) {
    return fail(e);
  }
});

export const resolverHandler = resolver.getDefinitions();
