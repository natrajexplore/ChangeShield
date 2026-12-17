# ChangeShield

**A Rovo CAB reviewer and MCP toolkit that checks firewall and ACL change requests in Jira Service Management against your Confluence security policy, before they reach the Change Advisory Board.**

[![CI](https://github.com/natrajexplore/ChangeShield/actions/workflows/ci.yml/badge.svg)](https://github.com/natrajexplore/ChangeShield/actions/workflows/ci.yml)
![Tests](https://img.shields.io/badge/tests-19%20passing-22c55e)
![Atlassian Forge](https://img.shields.io/badge/Atlassian-Forge-1d4ed8)
![Rovo](https://img.shields.io/badge/Rovo-agent%20%2B%20MCP-6d28d9)
![Node](https://img.shields.io/badge/runtime-nodejs24.x-339933)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

Built for **Codegeist 2026** · Category: Apps for Specialized Industries · Bonus: Best app with Atlassian MCP, Best Agents

![ChangeShield: change ticket, Confluence policy and past incidents become a CAB review](video/01-title.png)

---

## Contents

- [Why ChangeShield](#why-changeshield)
- [What it does](#what-it-does)
- [Three ways to use it](#three-ways-to-use-it)
- [Demo results (verified on a live site)](#demo-results-verified-on-a-live-site)
- [How scoring works](#how-scoring-works)
- [Writing your policy page](#writing-your-policy-page)
- [Install it (judges and users)](#install-it-judges-and-users)
- [Developer setup](#developer-setup)
- [Connect an external MCP client](#connect-an-external-mcp-client)
- [Architecture](#architecture)
- [Security and privacy](#security-and-privacy)
- [Testing](#testing)
- [Project layout](#project-layout)
- [Recent updates](#recent-updates)
- [Limitations and roadmap](#limitations-and-roadmap)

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

## Three ways to use it

One engine powers all three, with identical results.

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

## Demo results (verified on a live site)

The demo data in [`demo-data/`](demo-data) uses documentation and private IP ranges only. These results were checked on 2 December 2026 on a Forge demo site running the production deployment, through both the Rovo agent and the issue panel.

| Test | Surface | Result |
|---|---|---|
| **Ticket A**: temporary vendor SSH from `any` + Telnet to a switch | Rovo agent | **Critical, 100/100**, "Reject: violates network security policy (exception required)". Quotes `DENY-PORT tcp/23 FROM any`, lists Ticket D as a related incident, flags no rollback plan and no expiry, shows the rollback plan |
| **Ticket B**: partner API into the PCI network | Issue panel | **Medium, 20/100**, "Approve with conditions", one high finding: touches sensitive network PCI (policy clause quoted) |
| **Ticket C**: CDN ranges to a web server, logging on | Issue panel | **Low, 0/100**, "Approve as a standard change", no findings |
| **Paste-only rules** (`tickets.md`) | Rovo Studio agent | **High, 53/100**, wide port range with database ports, broad source, sensitive OT network, R3 shadowed by R2 |
| **Policy edit**: delete `SENSITIVE-NET 10.60.0.0/16 PCI`, re-run Ticket B | Issue panel | Drops to **Low, 0/100**: the policy really lives in Confluence |
| **Re-run** of the same ticket | Any | Identical findings and score |

## How scoring works

Each finding has a severity weight; the score is their sum, capped at 100.

| Severity | Weight |
|---|---|
| Critical | 40 |
| High | 20 |
| Medium | 10 |
| Low | 3 |

| Score | Level | Recommendation |
|---|---|---|
| 60–100 | Critical | Reject: remediate critical findings first |
| 35–59 | High | Return to requester for remediation before CAB |
| 15–34 | Medium | Approve with conditions |
| 0–14 | Low | Approve as a standard change |

Any critical finding lifts a Low or Medium result to at least High. Any **policy violation** changes the recommendation to "Reject: violates network security policy (exception required)", whatever the score. ChangeShield never calls a change "safe": with no findings, it says so and reminds the user that a human approver owns the decision.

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

The analyzer (`src/analyzer/`) is plain JavaScript with no Forge imports, so it's fully unit-tested and the same code runs behind every surface. `src/atlassian.js` holds the only Jira and Confluence calls.

## Security and privacy

- **Least privilege:** four scopes only: `read:jira-work`, `write:jira-work`, `search:confluence`, `read:page:confluence`.
- **Runs as the user:** every Jira and Confluence call uses `asUser()`, so ChangeShield only sees what the reviewer can see.
- **No data leaves Atlassian:** no egress permissions, no third-party LLM, no app database. The only data written is the CAB comment and a summary issue property, both on request.
- **Human in the loop:** `post-cab-review` is a `CREATE` action, so Rovo asks for confirmation and automation-triggered agents can't post on their own.
- **Grounded agent:** the agent prompt and `SKILL.md` forbid inventing findings, incidents or policy clauses, or calling a change safe.
- **No personal data stored.** See [PRIVACY.md](PRIVACY.md) and [TERMS.md](TERMS.md).

## Testing

```bash
npm test     # node --test test/*.test.js
```

20 unit tests cover every parser, every check, the policy directives, shadowing, scoring determinism, the per-platform rollback blocks and the full review flow with mocked Jira and Confluence APIs (including Confluence and incident-search failures). [GitHub Actions](https://github.com/natrajexplore/ChangeShield/actions/workflows/ci.yml) runs them on Node 22 for every push and pull request.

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
docs/                        Judge testing guide, Devpost text, video script, build plan
video/                       Slides and thumbnails for the demo video (HTML sources + PNGs)
.github/workflows/ci.yml     CI: npm ci + npm test on Node 22
PRIVACY.md · TERMS.md        Shown on the app's installation page
```

## Recent updates

| Date | Change |
|---|---|
| 2 Dec 2026 | **Rollback plan: one pasteable block per platform.** PAN-OS and Cisco commands were interleaved in a single list; each platform now has its own backup → removals → save block. Verified in Rovo. |
| 2 Dec 2026 | **Distribution enabled** (*Sharing with anyone*, Jira + Confluence) with a [privacy policy](PRIVACY.md) and [terms of service](TERMS.md). |
| 1 Dec 2026 | **Issue panel fix:** tickets never reviewed showed "Last posted review: on Invalid Date"; the line now appears only for a real saved review. |
| 1 Dec 2026 | **Deployed to production** and installed in Jira and Confluence; the full demo table above re-verified on the live site. |
| 1 Dec 2026 | **CI** with GitHub Actions, committed lockfile, video slides and thumbnails in `video/`. |

## Limitations and roadmap

**Limitations**
- IPv4 only. Named address and service objects are reported as "could not be expanded", not guessed.
- PAN-OS parsing covers security rules, not NAT or decryption policy.
- Cisco direction is inferred from ACL names (`OUTSIDE`, `INTERNET`, `UNTRUST`, `WAN`) when no zone is given.
- Shadowing is checked within one ticket, not against the live rulebase.

**What's next**
- Teamwork Graph integration to link each review to services, owners and deployments.
- Pull live rulebases through Forge Remote, so shadowing is checked against existing rules.
- An automation rule that reviews every new change request, plus a CAB dashboard of risk trends.
- IPv6, NAT policy and more firewall syntaxes.

## License

[MIT](LICENSE) © 2026 Nataraj Angappan
