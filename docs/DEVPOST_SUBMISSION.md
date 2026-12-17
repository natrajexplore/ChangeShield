# Devpost submission: ChangeShield

Copy each section into the matching field on the Codegeist 2026 "Enter a
Submission" form. Replace every `<...>` placeholder before submitting.

---

## Project name
ChangeShield

## Tagline (short)
A Rovo CAB reviewer and MCP toolkit that turns firewall change tickets, Confluence policy and past incidents into a deterministic, policy-aware review in seconds.

## Category
**Apps for Specialized Industries** (network security engineering).
ChangeShield encodes the judgment of a senior firewall reviewer: rule syntax across
vendors, which ports are dangerous from which zones, how to roll back on each
platform. That's the "insider knowledge turned into a solution" this category asks for.
*(Alternative: Apps for Software Teams, framed as deployment awareness for
infrastructure changes.)*

## Bonus prizes
- **Best app with Atlassian MCP** (selected; Devpost allows one)
- Best Agents – Rovo/Assignable agents (not selected)

## Inspiration
I've spent 10+ years as a network security engineer working on Palo Alto, Cisco ASA/ISE and
Check Point estates. The worst incidents I've seen didn't come from zero-days.
They came from approved change tickets: an `any` source left in a "temporary"
vendor rule, Telnet opened to fix a legacy switch, a database port exposed to a
partner zone. CAB meetings rarely have time to read every rule, and the security
policy that should catch these mistakes sits in a Confluence page nobody opens
during the meeting. All the context already exists in Atlassian, but nothing
connects it.

## What it does
ChangeShield reviews network change requests where they already live, in Jira Service Management:

1. **Parses the real rules** in the ticket: Palo Alto PAN-OS `set rulebase security rules` commands, Cisco ASA/IOS ACLs, or simple `RULE:` lines.
2. **Scores risk deterministically** with checks for any-source from untrusted zones, any destination, any service, wide port ranges, exposed management/database ports, broad source networks, sensitive destinations, shadowed and redundant rules, logging, missing rollback plans and temporary access without expiry.
3. **Applies your policy** from a Confluence page written in plain directives (`DENY-PORT tcp/3389 FROM untrust -- RDP never from internet`) and quotes the violated clause back.
4. **Finds related incidents** in Jira that mention the same destination hosts.
5. **Generates a vendor-specific rollback plan** (PAN-OS `delete ... / commit`, Cisco `no access-list ... / write memory`).
6. **Posts a CAB-ready comment** and stores the result as an issue property for reporting.

Three surfaces use the same engine: a **Rovo agent** (ChangeShield CAB Reviewer), a **Jira issue panel** built with UI Kit, and **MCP tools** (`rovo:mcp`) that Rovo Studio agents and third-party clients like Claude, Cursor and VS Code can call. That means a network engineer can check a change from their terminal before the ticket even exists. An open-source `SKILL.md` teaches any agent how to use the tools correctly.

## How we built it
- **Forge** app (Node.js 24 runtime) with `rovo:agent`, three `action` modules, `rovo:mcp`, `jira:issuePanel` (UI Kit) and an optional `rovo:skill` variant.
- **Deterministic analyzer** in plain JavaScript: a multi-vendor rule parser that normalises rules to zones, CIDRs and port ranges; a CIDR engine for containment and overlap; a risk engine with weighted severities; and rule-shadowing detection. Rovo explains the result and never decides it, so the same ticket always gets the same score.
- **Connected context:** Jira REST (issue, comments, issue properties, JQL enhanced search) and Confluence REST (CQL search, v2 pages), all called `asUser()` so ChangeShield only sees what the reviewer can see.
- **20 unit tests** covering every parser, check, policy directive and the end-to-end review flow with mocked Atlassian APIs.

## Challenges we ran into
- Normalising three very different rule syntaxes (PAN-OS lists in brackets, Cisco wildcard masks and named ports, App-ID with application-default) into one model without guessing.
- Keeping the LLM honest: the agent prompt and SKILL.md forbid inventing findings, and actions return compact JSON with only what the model should say.
- Designing the policy format so security teams can keep it in Confluence as readable prose with machine-readable lines, instead of yet another config screen.
- Working with Preview/EAP modules (`rovo:mcp`, `rovo:skill`) and their deployment constraints.

## Accomplishments that we're proud of
- One engine, three surfaces (agent, panel, MCP) with identical results.
- A real policy-as-a-Confluence-page workflow: edit the page, and the next review changes.
- Rollback plans that a network engineer can actually paste into a firewall.

## What we learned
- MCP plus skills changes who an Atlassian app serves: the same Forge actions now reach engineers in their IDE, not only users in Jira.
- Deterministic cores make AI features trustworthy enough for change control.

## What's next for ChangeShield
- Teamwork Graph integration: link reviews to services, owners and deployments.
- Pull live rulebases (Panorama, FMC, ASA) through Forge Remote to detect shadowing against existing rules, not only within a ticket.
- Automation rule to auto-review every new change request, plus a CAB dashboard of risk trends.
- IPv6, NAT and Check Point / FortiGate syntax.

## How the project meets the main technology requirement
ChangeShield is built entirely on **Atlassian Forge** (`manifest.yml`, Node.js 24 runtime) and integrates with **Jira / Jira Service Management** (reads change tickets, searches incidents with JQL, posts comments, stores issue properties, adds an issue panel), **Confluence** (reads the policy page via CQL and the v2 pages API) and **Rovo** (`rovo:agent`, `action`, `rovo:mcp`, optional `rovo:skill`). It was created new during the Submission Period.

## Bonus write-up: Best app with Atlassian MCP
The `rovo:mcp` module (`changeshield-mcp`) exposes three tools: `analyze-change-request`, `analyze-rule-text` and `post-cab-review`. They're available to customer-built agents in Rovo Studio and, once an admin enables external access, to any MCP client at `https://mcp.atlassian.com/forge/<appId>`. The repository ships an open-source `skills/network-change-review/SKILL.md` (Agent Skills format) that users can add to Claude, Cursor or VS Code so their agent knows when to call each tool, how to present severities and never to post without confirmation. `analyze-rule-text` needs no ticket, so engineers can check rules from their terminal while they draft the change, before it reaches CAB.

## Bonus write-up: Best Agents
**ChangeShield CAB Reviewer** is a `rovo:agent` with three actions (`GET`, `GET`, `CREATE`), conversation starters, a follow-up prompt and strict grounding rules. It works on the ticket in context, accepts pasted rules, and only writes to Jira after explicit confirmation (`CREATE` verb, so automation-triggered agents can't post). The actions are reusable tools other agents can invoke through `rovo:mcp`, and the `rovo:skill` variant bundles the same instructions as a reusable skill.

## Built with
forge, rovo, rovo-mcp, jira-service-management, confluence, ui-kit, javascript, node.js, mcp

## Links
- Demo video (YouTube, public, under 5 min): `https://youtu.be/Sp8nG_QPbOY`
- Project page: `https://devpost.com/software/changeshield`
- Installation link: given to the judges in the Devpost form, not published here
- Source code: `https://github.com/natrajexplore/ChangeShield`
- Testing instructions: `docs/JUDGE_TESTING.md` (paste into the testing field)
