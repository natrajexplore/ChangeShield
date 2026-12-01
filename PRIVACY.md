# ChangeShield privacy policy

_Last updated: 1 December 2026_

ChangeShield is an Atlassian Forge app that reviews firewall and ACL change requests in Jira. It is maintained by Nataraj Angappan as an open-source project.

## What the app reads

Every request runs as the signed-in user (`asUser()`), so ChangeShield can only see what that user can already see.

- **Jira:** the summary, description, issue type, status and project of the change request being reviewed, and the summaries of past incidents that mention the same destination addresses (found with Jira search).
- **Confluence:** the page titled "Network Security Change Policy", if the user can view it.
- **Text you paste:** firewall rules you give the Rovo agent or the MCP tool `analyze-rule-text`.

## What the app stores

- **Only when you ask it to post a review**, ChangeShield adds a comment to the ticket and saves a short summary as a Jira issue property (`changeshield-review`): the review time, risk level, score, recommendation, finding counts and finding codes such as `high:POLICY_VIOLATION:R1`. It contains no names, email addresses or account details.
- ChangeShield has no database or Forge storage of its own.

## Where data goes

- All processing happens inside Atlassian's Forge platform. The app declares no external network access (no egress), so it cannot send data outside Atlassian.
- When you use the Rovo agent or the MCP tools, the review result is passed to Rovo, which is governed by Atlassian's own terms and privacy policy.
- If a request fails, a short error message is written to the app's Forge logs, which Atlassian keeps for the developer.

## Personal data

ChangeShield does not collect, store or share personal data. Ticket and page content is read only for the duration of a review, except for the comment and issue property described above, which stay in your Jira site.

## Removing data

Uninstalling the app stops all access. Comments and the `changeshield-review` issue property remain in your Jira site until you delete them.

## Contact

Questions or requests: open an issue at https://github.com/natrajexplore/ChangeShield/issues.
