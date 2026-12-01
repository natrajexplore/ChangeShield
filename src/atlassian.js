/**
 * Thin wrappers over Jira and Confluence REST APIs.
 * All calls run asUser(), so ChangeShield only sees what the invoking user can see.
 */
import api, { route } from '@forge/api';
import { adfToText, storageToText } from './text';

const POLICY_TITLE = process.env.POLICY_PAGE_TITLE || 'Network Security Change Policy';
const PROPERTY_KEY = 'changeshield-review';

export async function getIssue(issueKey) {
  const res = await api.asUser().requestJira(
    route`/rest/api/3/issue/${issueKey}?fields=summary,description,issuetype,status,project`,
    { headers: { Accept: 'application/json' } },
  );
  if (!res.ok) {
    const msg = res.status === 404 ? 'not found or you do not have permission to view it' : `HTTP ${res.status}`;
    throw new Error(`Could not read issue ${issueKey}: ${msg}`);
  }
  const issue = await res.json();
  return {
    key: issue.key,
    summary: issue.fields.summary || '',
    description: adfToText(issue.fields.description),
    issueType: issue.fields.issuetype ? issue.fields.issuetype.name : null,
    status: issue.fields.status ? issue.fields.status.name : null,
    project: issue.fields.project ? issue.fields.project.key : null,
  };
}

/** Find the policy page by title and return its plain text, or null if none is visible. */
export async function getPolicyPage() {
  const cql = `type=page AND title="${POLICY_TITLE.replace(/"/g, '\\"')}"`;
  const search = await api.asUser().requestConfluence(
    route`/wiki/rest/api/search?cql=${cql}&limit=1`,
    { headers: { Accept: 'application/json' } },
  );
  if (!search.ok) return null;
  const data = await search.json();
  const hit = data.results && data.results[0];
  const pageId = hit && hit.content && hit.content.id;
  if (!pageId) return null;
  const page = await api.asUser().requestConfluence(
    route`/wiki/api/v2/pages/${pageId}?body-format=storage`,
    { headers: { Accept: 'application/json' } },
  );
  if (!page.ok) return null;
  const body = await page.json();
  return {
    id: pageId,
    title: body.title,
    url: body._links && body._links.webui ? body._links.webui : null,
    text: storageToText(body.body && body.body.storage ? body.body.storage.value : ''),
  };
}

async function searchJql(jql) {
  const res = await api.asUser().requestJira(route`/rest/api/3/search/jql`, {
    method: 'POST',
    headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
    body: JSON.stringify({ jql, fields: ['summary', 'status', 'issuetype', 'created'], maxResults: 5 }),
  });
  if (!res.ok) return null;
  const data = await res.json();
  return (data.issues || []).map((i) => ({
    key: i.key,
    summary: i.fields.summary,
    status: i.fields.status ? i.fields.status.name : null,
    type: i.fields.issuetype ? i.fields.issuetype.name : null,
    created: i.fields.created,
  }));
}

/** Past incidents mentioning any of the destination hosts in this change. */
export async function findRelatedIncidents(indicators, excludeKey) {
  if (!indicators.length) return [];
  const textClause = indicators.map((i) => `text ~ "\\"${i.replace(/\/\d+$/, '')}\\""`).join(' OR ');
  const exclude = excludeKey ? ` AND key != ${excludeKey}` : '';
  // Prefer Incident issue types; fall back when the site has no such type.
  const preferred = await searchJql(`(${textClause}) AND issuetype = Incident${exclude} ORDER BY created DESC`);
  if (preferred && preferred.length) return preferred;
  return (await searchJql(`(${textClause})${exclude} ORDER BY created DESC`)) || [];
}

export async function addComment(issueKey, adfBody) {
  const res = await api.asUser().requestJira(route`/rest/api/3/issue/${issueKey}/comment`, {
    method: 'POST',
    headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
    body: JSON.stringify({ body: adfBody }),
  });
  if (!res.ok) throw new Error(`Could not comment on ${issueKey}: HTTP ${res.status}`);
  return res.json();
}

/** Store the latest review on the issue so the panel and reports can read it back. */
export async function saveReviewProperty(issueKey, value) {
  const res = await api.asUser().requestJira(route`/rest/api/3/issue/${issueKey}/properties/${PROPERTY_KEY}`, {
    method: 'PUT',
    headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
    body: JSON.stringify(value),
  });
  return res.ok;
}

export async function getReviewProperty(issueKey) {
  const res = await api.asUser().requestJira(route`/rest/api/3/issue/${issueKey}/properties/${PROPERTY_KEY}`, {
    headers: { Accept: 'application/json' },
  });
  if (!res.ok) return null;
  const data = await res.json();
  return data.value || null;
}
