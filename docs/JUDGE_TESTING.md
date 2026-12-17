# ChangeShield: testing instructions for judges

Time needed: about 10 minutes. Everything below runs on your own test site; no
external accounts, keys or services are required.

## Prerequisites

- An Atlassian Cloud site with **Jira** (Jira Service Management preferred),
  **Confluence**, and **Rovo** enabled. The Codegeist demo sites have all three.
- Permission to create issues and Confluence pages.

## 1. Install (2 min)

1. Open the installation link from the Devpost submission (under "Additional info")
2. Install into **Jira**, then use the same link again for **Confluence** on the
   same site (Confluence access is only needed to read the policy page).
3. Accept the scopes: read/write Jira work, search Confluence, read Confluence pages.

## 2. Load demo data (4 min)

Copy-paste sources are in the repository: `demo-data/policy-page.md` and
`demo-data/tickets.md`.

1. **Confluence:** create a page titled exactly **Network Security Change Policy**
   in any space and paste the contents of `policy-page.md`.
2. **Jira:** create **Ticket D** (incident) first, then **Tickets A, B and C**.
   Paste each description exactly as shown.

## 3. Test the Rovo agent (2 min)

1. Open **Ticket A**. Open Rovo Chat, choose **ChangeShield CAB Reviewer**.
2. Click the starter *"Review the change request on this ticket for CAB"*
   (or type *"Review ITSM-123 for CAB"* with Ticket A's key).
3. Expect: **Critical, score 100, Reject: violates network security policy.**
   The Telnet policy clause is quoted from your Confluence page, Ticket D is listed as a
   related incident, and a PAN-OS + Cisco rollback plan is shown.
4. Say *"Post the review to the ticket."* Rovo asks for confirmation; confirm.
   A formatted CAB comment appears on Ticket A.
5. Ask *"Analyze these rules"* and paste the block from the "Paste-only test" in
   `tickets.md`. Expect **High, score 53**, including the sensitive OT network and a shadowed deny rule.

## 4. Test the issue panel (1 min)

1. On **Ticket C**, open the **ChangeShield CAB Review** panel (issue view → Apps).
2. Click **Run ChangeShield review**. Expect **Low, 0 findings, Approve as a standard change**.
3. On **Ticket B**, run it again. Expect **Medium, score 20**, with a PCI sensitive-network finding.

## 5. Test the MCP tools (optional, 2 min)

**Rovo Studio:** Rovo Studio → create an agent → Tools → add **ChangeShield MCP**
(tools: Analyze change request, Analyze rule text, Post CAB review). Ask it to
review Ticket A.

**External client (Claude, Cursor, VS Code):**

1. Atlassian Administration → Apps → Sites → *your site* → Connected apps →
   ChangeShield → turn on external MCP tools.
2. Add remote MCP server `https://mcp.atlassian.com/forge/1bb95875-ff8e-4498-b7e8-4d51dd570a36`.
3. Ask: *"Use ChangeShield to review <Ticket A key>."*

## What to look for

- **Determinism:** run the same review twice and the score and findings are identical.
- **Policy-driven:** edit the Confluence page (e.g. delete the `DENY-PORT tcp/23`
  line) and re-run Ticket A; the policy-violation finding disappears and the
  recommendation changes.
- **Permission-aware:** a user who cannot see a ticket gets a clear "not found or
  no permission" error, never data.

## Troubleshooting

| Symptom | Fix |
|---|---|
| Policy source says "baseline" | Page title must be exactly *Network Security Change Policy*, and the app must be installed in Confluence |
| No related incidents | Create Ticket D before Ticket A, and wait about a minute for Jira search indexing |
| Agent not listed in Rovo Chat | Refresh the page; agents appear a few minutes after install |
| "No firewall rules found" | Paste descriptions as plain text; each rule must be on one line |
