# ChangeShield

**A Rovo CAB reviewer and MCP toolkit that checks firewall and ACL change requests in Jira Service Management against your Confluence security policy, before they reach the Change Advisory Board.**

[![CI](https://github.com/natrajexplore/ChangeShield/actions/workflows/ci.yml/badge.svg)](https://github.com/natrajexplore/ChangeShield/actions/workflows/ci.yml)
![Tests](https://img.shields.io/badge/tests-20%20passing-22c55e)
![Atlassian Forge](https://img.shields.io/badge/Atlassian-Forge-1d4ed8)
![Rovo](https://img.shields.io/badge/Rovo-agent%20%2B%20MCP-6d28d9)
![Node](https://img.shields.io/badge/runtime-nodejs24.x-339933)
[![Demo video](https://img.shields.io/badge/demo-watch%20on%20YouTube-ff0000)](https://youtu.be/Sp8nG_QPbOY)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

Built for **Codegeist 2026** · Category: Apps for Specialized Industries · Bonus: Best app with Atlassian MCP

**[▶ Watch the 3-minute demo](https://youtu.be/Sp8nG_QPbOY)** · [Devpost project](https://devpost.com/software/changeshield)

[![Watch the ChangeShield demo video on YouTube](video/thumbnail-youtube-1280x720.png)](https://youtu.be/Sp8nG_QPbOY)

| At a glance | |
|---|---|
| **Who it's for** | Change managers, CAB members, and the network engineers who write the rules |
| **What goes in** | A Jira change ticket, or pasted Palo Alto, Cisco or `RULE:` lines |
| **What it checks against** | Your own Confluence policy page, plus past Jira incidents |
| **What comes out** | Score from 0 to 100, findings with fixes, quoted policy clauses and a rollback plan |
| **Where it runs** | Rovo Chat, a Jira issue panel, and MCP tools for other agents |
| **Built on** | Atlassian Forge only: no external servers, no app database, no third-party AI model |

**Short on time?**

| You want to… | Go to |
|---|---|
| Watch it work | [3-minute demo](https://youtu.be/Sp8nG_QPbOY) |
| Run the engine with no Atlassian account | [Try the engine in 30 seconds](#try-the-engine-in-30-seconds) |
| Test it on your own site | [`docs/JUDGE_TESTING.md`](docs/JUDGE_TESTING.md), about 10 minutes |
| See a full review, from ticket to score | [One ticket, start to finish](#one-ticket-start-to-finish) |
| Call it from your own agent | [Tool reference](#tool-reference) |

---

## Contents

- [Why ChangeShield](#why-changeshield)
- [See it in action](#see-it-in-action)
- [One ticket, start to finish](#one-ticket-start-to-finish)
- [What it does](#what-it-does)
- [Try the engine in 30 seconds](#try-the-engine-in-30-seconds)
- [Three ways to use it](#three-ways-to-use-it)
- [Tool reference](#tool-reference)
- [Demo results (verified on a live site)](#demo-results-verified-on-a-live-site)
- [The 16 checks](#the-16-checks)
- [How scoring works](#how-scoring-works)
- [Supported rule formats](#supported-rule-formats)
- [Writing your policy page](#writing-your-policy-page)
- [Install it (judges and users)](#install-it-judges-and-users)
- [Developer setup](#developer-setup)
- [Connect an external MCP client](#connect-an-external-mcp-client)
- [Architecture](#architecture)
- [Design decisions](#design-decisions)
- [Security and privacy](#security-and-privacy)
- [Testing](#testing)
- [Troubleshooting](#troubleshooting)
- [FAQ](#faq)
- [Project layout](#project-layout)
- [Recent updates](#recent-updates)
- [Limitations and roadmap](#limitations-and-roadmap)
- [Contributing](#contributing)

---

## Why ChangeShield

Network change requests are where outages and breaches start: an `any` source left in a "temporary" vendor rule, Telnet opened to fix a legacy switch, a database port exposed to a partner zone. CABs review dozens of changes an hour. Nobody reads every rule line by line, and the policy they should check against sits in a Confluence page nobody opens during the meeting.

All the context already lives in Atlassian. ChangeShield connects it:

| Context | Where it lives | What ChangeShield does with it |
|---|---|---|
| The proposed rules | Jira / JSM change ticket | Parses PAN-OS, Cisco ASA/IOS and `RULE:` lines into one model |
| Your security policy | A Confluence page | Reads plain-text directives and quotes the violated clause back |
| History | Past Jira incidents | Finds incidents that mention the same destination hosts |

The result is a CAB-ready review in seconds. **The score comes from code, not a language model**, so the same ticket and policy always get the same answer. Rovo explains the result; it never invents it.

## See it in action

Screenshots from the live demo site, 17 December 2026.

**1. Ask the agent on the ticket, then confirm before anything is posted**

| The verdict, with reasons and fixes | Rovo asks before posting |
|---|---|
| <img src="docs/images/agent-verdict.png" width="400" alt="ChangeShield agent in Rovo Chat: Critical risk, score 100 out of 100, reject because it violates network security policy"> | <img src="docs/images/agent-confirm.png" width="400" alt="Rovo confirmation card for Post CAB review on SECOPS-166"> |

**2. The CAB gets a structured comment on the ticket**

<img src="docs/images/cab-comment.png" width="820" alt="CAB review comment in Jira listing critical, high and medium findings, each with a fix">

**3. Change the policy in Confluence, and the result changes**

The same ticket in the issue panel, before and after deleting the `SENSITIVE-NET 10.60.0.0/16 PCI` line from the policy page. No redeploy, no settings screen.

| With the PCI line: Medium, 20/100 | Without it: Low, 0/100 |
|---|---|
| <img src="docs/images/panel-medium.png" width="400" alt="Issue panel: Medium risk, 20 out of 100, touches sensitive network PCI"> | <img src="docs/images/panel-low.png" width="400" alt="Issue panel: Low risk, 0 out of 100, approve as a standard change"> |

**4. Reuse the same tools in your own Rovo Studio agent**

<img src="docs/images/studio-agent-findings.png" width="400" alt="Custom Rovo Studio agent quoting the policy clause MIN-SOURCE-PREFIX 20 and flagging the sensitive OT network">

## One ticket, start to finish

This is Ticket A from [`demo-data/tickets.md`](demo-data/tickets.md). It looks like routine vendor access:

```text
Vendor Acme Networks needs temporary access for 2 weeks to troubleshoot.

set rulebase security rules "Vendor-SSH" from untrust to dmz source any destination 10.50.1.10 application ssh service application-default action allow
access-list OUTSIDE_IN extended permit tcp any host 10.50.1.25 eq 23
```

ChangeShield returns **Critical, 100/100: Reject: violates network security policy (exception required)**, with nine findings:

| Severity | Where | Finding | Policy clause quoted |
|---|---|---|---|
| Critical | R2 `OUTSIDE_IN` | Telnet (cleartext) exposed | |
| Critical | R2 `OUTSIDE_IN` | Policy violation: tcp/23 is prohibited | `DENY-PORT tcp/23 FROM any` |
| High | R1 `Vendor-SSH` | Any source allowed from an untrusted zone | |
| High | R1 `Vendor-SSH` | SSH (management) exposed | |
| High | R2 `OUTSIDE_IN` | Any source allowed from an untrusted zone | |
| Medium | Ticket | No rollback or back-out plan | |
| Medium | Ticket | Temporary access with no expiry date | `REQUIRE-EXPIRY-FOR-TEMPORARY` |
| Low | R1 `Vendor-SSH` | Rule does not log | `REQUIRE-LOGGING` |
| Low | R2 `OUTSIDE_IN` | Rule does not log | `REQUIRE-LOGGING` |

- **The score:** 2 × 40 + 3 × 20 + 2 × 10 + 2 × 3 = 166, capped at 100.
- **The history:** it finds a past incident, "Brute-force SSH attempts against DMZ bastion 10.50.1.10", because the ticket opens SSH to that same host.
- **The way back:** it writes a rollback block for each firewall platform, shown in the next section.
- **The fix:** every finding comes with one. For R1: "Restrict the source to the specific partner, VPN pool or jump-host CIDRs that need access."

## What it does

1. **Parses the real rules** in the ticket: Palo Alto PAN-OS `set rulebase security rules` commands, Cisco ASA/IOS access lists, or simple `RULE:` lines. Objects it can't expand are reported, never guessed.
2. **Runs 16 deterministic checks**: any-source from untrusted zones, any destination, any service, wide port ranges, exposed management and database ports, broad sources, sensitive destinations, shadowed and redundant rules, missing logging, missing rollback plans and temporary access with no expiry.
3. **Applies your policy** from a Confluence page and quotes the clause, for example `DENY-PORT tcp/23 FROM any`.
4. **Finds related incidents** in Jira for the same destination hosts.
5. **Writes a rollback plan with one pasteable block per platform**: PAN-OS (snapshot, delete, commit) and Cisco (backup, `no access-list …`, `write memory`).
6. **Posts a CAB comment** to the ticket only after you confirm, and stores a short summary as an issue property.

Example rollback plan for a ticket that mixes both platforms:

```text
# Palo Alto (PAN-OS configure mode): take a named config snapshot first
save config to pre-change-backup.xml
delete rulebase security rules "Vendor-SSH"
commit description "Rollback ChangeShield-reviewed change"

! Cisco ASA/IOS: back up the running config first
copy running-config flash:pre-change-backup.cfg
no access-list OUTSIDE_IN extended permit tcp any host 10.50.1.25 eq 23
write memory

# Verify: confirm hit counts are zero and the service owner confirms expected state
```

## Try the engine in 30 seconds

The analyzer is plain JavaScript, so you can run it with Node.js alone: no Atlassian account, no `npm install`.

```bash
git clone https://github.com/natrajexplore/ChangeShield.git
cd ChangeShield
node -e "const {reviewText,forAgent}=require('./src/review'); console.log(forAgent(reviewText('RULE: name=rdp action=allow src=any dst=10.50.1.30 port=tcp/3389 from=untrust to=dmz log=yes')))"
```

It prints the same structured result the agent receives (shortened here):

```js
{
  verdict: 'High risk (score 40/100): Return to requester for remediation before CAB',
  findings: [
    { severity: 'high', rule: 'R1 rdp', title: 'Any source allowed from untrusted or unknown zone', … },
    { severity: 'high', rule: 'R1 rdp', title: 'RDP exposed', … },
  ],
  rollback: …,
  policySource: 'ChangeShield baseline (no Confluence policy page found)'
}
```

With no Confluence page to read, this uses the built-in baseline policy and says so in `policySource`.

## Three ways to use it

One engine and one policy page power all three, so the same rules get the same findings everywhere. Reviewing a ticket also adds the ticket-level checks (rollback plan, expiry) and the incident search.

| Surface | Forge module | Who it's for |
|---|---|---|
| **ChangeShield CAB Reviewer** agent in Rovo Chat, on the ticket | `rovo:agent` + 3 `action` modules | CAB members and change managers |
| **ChangeShield CAB Review** issue panel | `jira:issuePanel` (UI Kit) | Anyone who prefers a button to a chat |
| **ChangeShield MCP** tools for Rovo Studio agents and external MCP clients | `rovo:mcp` | Network engineers checking rules from their own AI tools, before a ticket exists |

| Action / MCP tool | Verb | Purpose |
|---|---|---|
| `analyze-change-request` | GET | Review a Jira change ticket by issue key |
| `analyze-rule-text` | GET | Review pasted rules against the same policy page, no ticket needed |
| `post-cab-review` | CREATE | Post the review as a ticket comment (Rovo asks for confirmation) |

The repo also ships an open-source agent skill, [`skills/network-change-review/SKILL.md`](skills/network-change-review/SKILL.md), that teaches any agent when to call each tool, how to present severities and never to post without confirmation. `manifest.skill-eap.yml` bundles it as a `rovo:skill` for development environments while that module is in EAP.

## Tool reference

The Rovo agent, Rovo Studio agents and MCP clients all call the same three tools.

| Tool | Input | Limits |
|---|---|---|
| `analyze-change-request` | `issueKey` (required), for example `ITSM-42` | One ticket per call |
| `analyze-rule-text` | `ruleText` (required), one rule per line | 20,000 characters |
| `post-cab-review` | `issueKey` (required), `reviewerNote` (optional) | Notes are cut at 1,000 characters |

Both `analyze` tools return the same fields:

| Field | What it holds |
|---|---|
| `verdict` | One line with the level, score and recommendation |
| `counts` | Number of findings per severity |
| `findings[]` | `severity`, `rule`, `title`, `detail`, `fix`, and `policyClause` when a policy line applies, sorted worst first |
| `rulesParsed[]` | The rule lines that were read, as written |
| `unparsedLines[]` | Lines that look like allow rules but couldn't be read. **These were not reviewed** |
| `relatedIncidents[]` | `key`, `summary`, `status`, `type`, `created` (ticket reviews only) |
| `rollback` | Pasteable rollback plan |
| `policySource` | The Confluence page used, or "ChangeShield baseline" |

`post-cab-review` runs the review again, so the comment reflects the ticket as it is now. It returns `{ posted, issueKey, verdict }`.

Failures come back as `{ "error": "…" }` in plain words, for example `Could not read issue ITSM-42: not found or you do not have permission to view it`. The agent is told to repeat the message and not guess a result.

**Things to ask the agent**

- "Review the change request on this ticket for CAB"
- "Analyze these rules", then paste them
- "What's the rollback plan for this change?"
- "Post the review to the ticket"

## Demo results (verified on a live site)

The demo data in [`demo-data/`](demo-data) uses documentation and private IP ranges only. These results were checked on 17 December 2026 on a Forge demo site running the production deployment, through the Rovo agent, the issue panel and a custom Rovo Studio agent.

| Test | Surface | Result |
|---|---|---|
| **Ticket A**: temporary vendor SSH from `any` + Telnet to a switch | Rovo agent | **Critical, 100/100**, "Reject: violates network security policy (exception required)". Quotes `DENY-PORT tcp/23 FROM any`, lists Ticket D as a related incident, flags no rollback plan and no expiry, shows the rollback plan |
| **Ticket B**: partner API into the PCI network | Issue panel | **Medium, 20/100**, "Approve with conditions", one high finding: touches sensitive network PCI (policy clause quoted) |
| **Ticket C**: CDN ranges to a web server, logging on | Issue panel | **Low, 0/100**, "Approve as a standard change", no findings |
| **Paste-only rules** (`tickets.md`) | Rovo Studio agent | **High, 53/100**, wide port range with database ports, broad source, sensitive OT network, R3 shadowed by R2 |
| **Policy edit**: delete `SENSITIVE-NET 10.60.0.0/16 PCI`, re-run Ticket B | Issue panel | Drops to **Low, 0/100**: the policy really lives in Confluence |
| **Re-run** of the same ticket | Any | Identical findings and score |

## The 16 checks

| # | Check | Severity |
|---|---|---|
| 1 | Any source from an untrusted or unknown zone | High; Critical if the destination or service is also `any` |
| 2 | Any source from an internal zone | Medium |
| 3 | Any destination | High |
| 4 | Any port or service | High |
| 5 | Wide port range (more than 1,000 ports) | Medium |
| 6 | Management, database or cleartext ports exposed (SSH, RDP, Telnet, FTP, SMB, SQL and others) | From an untrusted zone: High, or Critical for Telnet and FTP. Medium for broad internal sources, and for Telnet or FTP between internal zones |
| 7 | Source network broader than the policy allows | Medium |
| 8 | Reaches a sensitive network from your policy | High from an untrusted zone, otherwise Medium |
| 9 | Breaks a `DENY-PORT` line in your policy | Critical, and the recommendation becomes Reject |
| 10 | Logging is switched off, or missing when your policy requires it | Low |
| 11 | Shadowed by an earlier rule with the opposite action | Medium |
| 12 | Redundant: already covered by an earlier rule | Low |
| 13 | Ticket has no rollback plan | Medium |
| 14 | Temporary access with no expiry date | Medium |
| 15 | Named objects that can't be expanded | Info |
| 16 | No firewall rules found in the ticket | Info |

Checks 1–10 and 15 look at each allow rule, 11–12 compare rules with each other, and 13, 14 and 16 apply only when reviewing a ticket.

**Ports behind check 6**

| Group | Ports |
|---|---|
| Remote access and management | 22 SSH, 3389 RDP, 5900 VNC, 161 SNMP |
| Cleartext | 21 FTP, 23 Telnet |
| Windows services | 135 MS-RPC, 139 NetBIOS, 445 SMB |
| Databases and data stores | 1433 MS SQL, 1521 Oracle, 3306 MySQL, 5432 PostgreSQL, 6379 Redis, 9200 Elasticsearch, 27017 MongoDB |

A range counts too: `range 1000 5000` is flagged for the database ports hidden inside it.

**How related incidents are found.** ChangeShield searches Jira for up to five destination addresses from the rules (hosts and networks of /24 or smaller). It looks at Incident tickets first, falls back to any ticket type, and returns the five newest matches the reviewer can see. Incidents add context; they never change the score.

## How scoring works

Each finding has a severity weight; the score is their sum, capped at 100.

| Severity | Weight |
|---|---|
| Critical | 40 |
| High | 20 |
| Medium | 10 |
| Low | 3 |
| Info | 0 |

| Score | Level | Recommendation |
|---|---|---|
| 60–100 | Critical | Reject: remediate critical findings first |
| 35–59 | High | Return to requester for remediation before CAB |
| 15–34 | Medium | Approve with conditions |
| 0–14 | Low | Approve as a standard change |

**Worked example:** the paste-only rules in the demo table have five medium findings and one low finding: 5 × 10 + 3 = **53**, which is High.

Any critical finding lifts a Low or Medium result to at least High. Any **policy violation** changes the recommendation to "Reject: violates network security policy (exception required)", whatever the score. ChangeShield never calls a change "safe": with no findings, it says so and reminds the user that a human approver owns the decision.

## Supported rule formats

Put one rule per line in the ticket description, or paste the lines into chat. Other text in the ticket is ignored.

| Format | Example |
|---|---|
| Palo Alto PAN-OS | `set rulebase security rules "Vendor-SSH" from untrust to dmz source any destination 10.50.1.10 application ssh service application-default action allow` |
| Cisco ASA / IOS | `access-list OUTSIDE_IN extended permit tcp any host 10.50.1.25 eq 23` |
| Vendor-neutral | `RULE: name=finco-api action=allow src=198.51.100.0/24 dst=10.60.4.20 port=tcp/443 from=partner to=pci log=yes` |

PAN-OS lists (`[ 203.0.113.0/24 198.51.100.64/26 ]`), Cisco wildcard masks and netmasks, port ranges and common port names are understood. `RULE:` lines accept comma-separated `src`, `dst` and `port` values, plus an optional `expiry=YYYY-MM-DD`. Lines that look like allow rules but can't be parsed are returned to the agent and MCP tools as `unparsedLines` for a manual check.

## Writing your policy page

Create a Confluence page titled **Network Security Change Policy** in any space (or set your own title with `forge variables set POLICY_PAGE_TITLE "…"`). Write prose for humans and add one directive per line; the text after `--` is quoted back in findings. Confluence may turn a typed `--` into a dash (`–`); that works too.

| Directive | Example | Effect |
|---|---|---|
| `DENY-PORT` | `DENY-PORT tcp/3389 FROM untrust -- RDP must never be exposed` | Policy violation when that port is allowed from that zone |
| `SENSITIVE-NET` | `SENSITIVE-NET 10.60.0.0/16 PCI -- needs PCI owner sign-off` | Finding when a rule reaches that network: High from an untrusted zone, Medium otherwise |
| `MIN-SOURCE-PREFIX` | `MIN-SOURCE-PREFIX 20` | Flags inbound sources broader than /20 |
| `REQUIRE-LOGGING` | `REQUIRE-LOGGING` | Flags allow rules that don't log |
| `REQUIRE-EXPIRY-FOR-TEMPORARY` | `REQUIRE-EXPIRY-FOR-TEMPORARY` | Flags "temporary" changes with no expiry date |
| `UNTRUSTED-ZONES` | `UNTRUSTED-ZONES untrust,internet,outside,guest,partner` | Zones treated as untrusted |

Without a policy page, ChangeShield uses a built-in baseline (Telnet banned, /16 minimum source prefix, expiry required for temporary access) and says so in the result. A full example is in [`demo-data/policy-page.md`](demo-data/policy-page.md); the reference is in [`policy-directives.md`](skills/network-change-review/references/policy-directives.md).

## Install it (judges and users)

1. Open the **installation link** from the Devpost submission and install into **Jira**, then use the same link again for **Confluence** on the same site. Confluence access is only used to read the policy page.
2. Create the policy page and the demo tickets from [`demo-data/`](demo-data): Ticket D (the incident) first, then A, B and C. Wait 2–3 minutes for Jira search to index Ticket D.
3. Open Ticket A → **Rovo Chat** → **ChangeShield CAB Reviewer** → "Review the change request on this ticket for CAB".

Full step-by-step instructions with expected results and troubleshooting: [`docs/JUDGE_TESTING.md`](docs/JUDGE_TESTING.md).

## Developer setup

Prerequisites: Node.js 22 or 24 (Forge CLI 16 doesn't support newer releases), an Atlassian account and an [API token](https://id.atlassian.com/manage-profile/security/api-tokens).

```bash
npm install -g @forge/cli
forge login                      # Atlassian email + API token
forge site provision             # free Forge demo site, if you don't have one

git clone https://github.com/natrajexplore/ChangeShield.git && cd ChangeShield
npm install
npm test                         # 20 unit tests, no Atlassian access needed
forge register                   # creates your app and writes its id into manifest.yml
forge lint
forge deploy -e production
forge install -e production --site <your-site>.atlassian.net -p Jira
forge install -e production --site <your-site>.atlassian.net -p Confluence
```

> **Windows with a newer Node:** run the CLI on a supported Node through a small wrapper, for example a `forge22.cmd` containing `"<path to node 22>\node.exe" "%APPDATA%\npm\node_modules\@forge\cli\out\bin\cli.js" %*`. It's git-ignored here because the path is machine-specific.

Useful while developing:

```bash
forge deploy -e development && forge install --site <your-site>.atlassian.net -p Jira
forge tunnel                                   # live-reload against the development install
forge logs -e production --since 15m
forge variables set POLICY_PAGE_TITLE "Firewall Standard v3"
```

**Deploying from 5 January 2027:** Atlassian will [require `app.rovo` metadata](https://developer.atlassian.com/platform/forge/manifest-reference/modules/rovo-mcp/) for apps with a `rovo:mcp` module. It applies to new deployments, so add this block under `app:` before your next one:

```yaml
  rovo:
    tag: cshield
    description: Reviews firewall and ACL changes against your Confluence policy, with risk and rollback
    keywords: [firewall, acl, change-review, cab, risk, rollback]
```

**Sharing with other sites:** Developer console → ChangeShield → Distribution → Edit → *Sharing with anyone*, tick Jira and Confluence, then copy the installation link.

**rovo:skill (EAP):** `rovo:skill` only deploys to development environments during the EAP. `manifest.skill-eap.yml` is a validated variant that adds it:

```bash
cp manifest.yml manifest.prod.yml && cp manifest.skill-eap.yml manifest.yml
forge deploy -e development
cp manifest.prod.yml manifest.yml     # restore before any production deploy
```

Keep the app id line identical in both manifests after `forge register`.

## Connect an external MCP client

1. Atlassian Administration → Apps → Sites → your site → Connected apps → ChangeShield → enable external MCP tools.
2. Add the remote MCP server `https://mcp.atlassian.com/forge/<appId>` to your client, where `<appId>` is the UUID after `ari:cloud:ecosystem::app/` in `manifest.yml`.
3. Optionally add `skills/network-change-review/SKILL.md` to the client's skills.

> **Status:** the tools work in Rovo Studio agents (see the demo results). The connection from an external client follows Atlassian's documented setup but hasn't been tested end to end yet.

Known Preview limitation: `asUser()` calls from external clients need a consent entry under Connected apps, so open the app once in Jira first.

## Architecture

![ChangeShield architecture: sources, rule parser, risk engine, three surfaces](video/02-architecture.png)

```mermaid
flowchart LR
  T[Jira / JSM change ticket] --> P
  C[Confluence policy page] --> P
  I[Past incidents via JQL] --> P
  subgraph Forge["Atlassian Forge app (every call asUser)"]
    P[Rule parser<br/>PAN-OS · Cisco · RULE:] --> E[Risk engine<br/>16 checks · policy · shadowing · score · rollback]
  end
  E --> A[Rovo agent<br/>CAB Reviewer]
  E --> UI[Jira issue panel<br/>UI Kit]
  E --> M[Rovo MCP tools]
  A -- "post-cab-review (on confirm)" --> J[(Ticket comment +<br/>issue property)]
  UI -- "Post CAB review" --> J
```

**What happens during a review**

```mermaid
sequenceDiagram
  actor R as Reviewer
  participant A as Rovo agent
  participant S as ChangeShield (Forge)
  participant J as Jira
  participant C as Confluence
  R->>A: Review this ticket for CAB
  A->>S: analyze-change-request
  S->>J: Read the ticket (as the reviewer)
  S->>C: Find and read the policy page
  S->>S: Parse rules, run 16 checks, score
  S->>J: Search for related incidents
  S-->>A: Verdict, findings, rollback
  A-->>R: Explains the result
  R->>A: Post the review to the ticket
  A->>R: Confirm?
  R->>A: Confirm
  A->>S: post-cab-review
  S->>J: Add comment + issue property
```

If the policy page can't be read, the review continues on the built-in baseline and says so. If the incident search fails, the review continues without incidents.

The analyzer (`src/analyzer/`) is plain JavaScript with no Forge imports, so it's fully unit-tested and the same code runs behind every surface. `src/atlassian.js` holds the only Jira and Confluence calls.

## Design decisions

| Decision | Why |
|---|---|
| **Code scores, AI explains** | A change board has to defend its decisions. The same ticket and policy must give the same answer every time, and each point must trace back to a named check |
| **Policy in a Confluence page** | Security teams can already edit, review and version a page. There is no settings screen to maintain, and the reason text is quoted back to the requester |
| **Everything runs as the user** | No service account that sees more than the reviewer does |
| **Posting is a separate, confirmed step** | A CAB comment is a record people act on, so a person decides when it is written |
| **One engine for every surface** | An engineer checking pasted rules and a CAB member reading the ticket get the same findings |
| **Report unknowns** | A named object could contain anything. ChangeShield says it can't see inside instead of assuming it's fine |

## Security and privacy

- **Least privilege:** four scopes only: `read:jira-work`, `write:jira-work`, `search:confluence`, `read:page:confluence`.
- **Runs as the user:** every Jira and Confluence call uses `asUser()`, so ChangeShield only sees what the reviewer can see.
- **No data leaves Atlassian:** no egress permissions, no third-party LLM, no app database. If an admin enables external MCP tools, review results also go to the MCP client you connect. The only data written is the CAB comment and a summary issue property, both on request.
- **Human in the loop:** `post-cab-review` is a `CREATE` action, so Rovo asks for confirmation and automation-triggered agents can't post on their own.
- **Grounded agent:** the agent prompt and `SKILL.md` forbid inventing findings, incidents or policy clauses, or calling a change safe.
- **No personal data stored.** See [PRIVACY.md](PRIVACY.md) and [TERMS.md](TERMS.md).

## Testing

```bash
npm test     # node --test test/*.test.js
```

20 unit tests cover every parser, every check, the policy directives, pasted rules against the policy page, shadowing, scoring determinism, the per-platform rollback blocks and the full review flow with mocked Jira and Confluence APIs (including Confluence and incident-search failures). [GitHub Actions](https://github.com/natrajexplore/ChangeShield/actions/workflows/ci.yml) runs them on Node 22 for every push and pull request.

## Troubleshooting

| Symptom | Fix |
|---|---|
| Policy source says "baseline" | The page title must be exactly *Network Security Change Policy*, you need permission to view it, and the app must be installed in **Confluence** as well as Jira |
| No related incidents | Create the incident first, then wait 2–3 minutes for Jira to index it |
| Agent not listed in Rovo Chat | Refresh the page; agents can take a few minutes to appear after installing |
| "No firewall rules found in the ticket" | Paste the rules as plain text, one complete rule per line |
| `forge` commands fail on a new Node.js version | Use Node.js 22 or 24 |

## FAQ

**Does it approve or block changes?** No. It recommends, and a human approver decides. It never transitions a ticket or touches a firewall.

**Does it connect to my firewalls?** No. It reads the rules written in the ticket or pasted into chat. The rollback plan is text for an engineer to review and run.

**Do I need Jira Service Management?** No. It works on any Jira issue type. Jira Service Management adds the Change and Incident types that fit best.

**What if a rule doesn't name a zone?** An `any` source with no zone is treated as untrusted. Cisco access lists named `OUTSIDE`, `INTERNET`, `UNTRUST` or `WAN` are treated as untrusted too.

**Can I turn off a check?** Not individually. Your policy page controls denied ports, sensitive networks, the source size limit, logging and which zones are untrusted.

**Does an AI model see my tickets?** When you use the agent, Rovo handles the chat and the review result under Atlassian's terms. The issue panel uses no AI model at all.

## Project layout

```
manifest.yml                 Forge modules, scopes, runtime (nodejs24.x, arm64)
manifest.skill-eap.yml       Variant adding rovo:skill for development (EAP)
src/
  index.js                   Rovo actions (also MCP tools) + issue panel resolver
  atlassian.js               Jira / Confluence REST calls, all asUser()
  review.js                  Orchestration, agent payload, ADF comment, issue property
  text.js                    ADF and Confluence storage → plain text
  analyzer/
    ruleParser.js            PAN-OS / Cisco ASA/IOS / RULE: → normalised rules
    riskEngine.js            Checks, scoring, shadowing, per-platform rollback plan
    policy.js                Confluence policy directives + baseline policy
    cidr.js                  IPv4 CIDR maths (containment, overlap)
  frontend/index.jsx         UI Kit issue panel
skills/network-change-review/  Open-source SKILL.md + policy directive reference
demo-data/                   Confluence policy page + demo tickets with expected results
test/analyzer.test.js        20 unit tests
docs/                        Judge testing guide, Devpost text, video script, build plan, screenshots
video/                       Slides and thumbnails for the demo video (HTML sources + PNGs)
.github/workflows/ci.yml     CI: npm ci + npm test on Node 22
PRIVACY.md · TERMS.md        Shown on the app's installation page
```

## Recent updates

The Codegeist 2026 entry is commit [`70aa1f1`](https://github.com/natrajexplore/ChangeShield/tree/70aa1f1). Later commits on `main` change documentation only.

| Date | Change |
|---|---|
| 25 Dec 2026 | **README only:** worked ticket, tool reference, review sequence, design decisions and FAQ. No code changes. |
| 17 Dec 2026 | **Pasted rules now use your Confluence policy.** They were always checked against the built-in baseline, so sensitive networks and your own source limit were missed. Deployed and verified in Rovo Studio. |
| 14 Dec 2026 | **Policy fix:** directives still work when Confluence turns `--` into a dash. Also fixed a garbled separator in the issue panel. |
| 2 Dec 2026 | **Rollback plan: one pasteable block per platform.** PAN-OS and Cisco commands were interleaved in a single list; each platform now has its own backup → removals → save block. Verified in Rovo. |
| 2 Dec 2026 | **Distribution enabled** (*Sharing with anyone*, Jira + Confluence) with a [privacy policy](PRIVACY.md) and [terms of service](TERMS.md). |
| 1 Dec 2026 | **Issue panel fix:** tickets never reviewed showed "Last posted review: on Invalid Date"; the line now appears only for a real saved review. |
| 1 Dec 2026 | **Deployed to production** and installed in Jira and Confluence; the full demo table above re-verified on the live site. |
| 1 Dec 2026 | **CI** with GitHub Actions, committed lockfile, video slides and thumbnails in `video/`. |

## Limitations and roadmap

**Limitations**
- **A review only covers the rules it can read.** A ticket with no readable rules scores 0 and shows "No firewall rules found in the ticket": treat that as *not reviewed*, not as low risk. Compare the number of rules parsed with the number in the ticket.
- Rules must be complete on one line. PAN-OS exports that split a rule over several `set` lines aren't merged, and Panorama `set device-group …` lines aren't read yet.
- IPv4 only. Named address and service objects are reported as "could not be expanded", not guessed.
- PAN-OS parsing covers security rules, not NAT or decryption policy.
- Cisco direction is inferred from ACL names (`OUTSIDE`, `INTERNET`, `UNTRUST`, `WAN`) when no zone is given.
- Shadowing is checked within one ticket, not against the live rulebase.

**What's next**
- Show unread lines in the panel and the CAB comment, and never recommend approval when part of a change couldn't be read.
- Panorama device-group and multi-vsys rules.
- Teamwork Graph integration to link each review to services, owners and deployments.
- Pull live rulebases through Forge Remote, so shadowing is checked against existing rules.
- An automation rule that reviews every new change request, plus a CAB dashboard of risk trends.
- IPv6, NAT policy and more firewall syntaxes.

## Contributing

Issues and pull requests are welcome, especially rule lines that ChangeShield reads wrongly. Please replace real addresses with [documentation ranges](https://www.rfc-editor.org/rfc/rfc5737) such as `203.0.113.0/24`.

1. Add a failing example to `test/analyzer.test.js`.
2. Fix it in `src/analyzer/`. This folder has no Forge imports, so you don't need an Atlassian site.
3. Run `npm test`. CI runs the same command on your pull request.

## License

[MIT](LICENSE) © 2026 Nataraj Angappan
