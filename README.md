# ChangeShield

**A Rovo CAB reviewer and MCP toolkit for firewall and ACL changes in Jira Service Management.**

Network change requests are where outages and breaches start: an `any` source
left in a "temporary" rule, Telnet opened for a vendor, a database port exposed
to a partner zone. CAB reviewers rarely have time to read every rule line by
line, and the policy they should check against lives in a Confluence page nobody
opens during the meeting.

ChangeShield connects the three pieces of context that already exist in
Atlassian, the **change ticket** (Jira/JSM), the **security policy**
(Confluence) and **past incidents** (Jira), and turns them into a CAB-ready
review in seconds:

- Parses the real rules in the ticket: **Palo Alto PAN-OS** set commands, **Cisco ASA/IOS** ACLs, or simple `RULE:` lines.
- Runs **deterministic risk checks** (any-source from untrusted zones, any service, exposed management/database ports, broad sources, sensitive networks, shadowed or redundant rules, missing logging, missing rollback, temporary access without expiry).
- Applies **your policy** from a Confluence page written in plain directives (`DENY-PORT tcp/3389 FROM untrust -- ...`).
- Finds **related incidents** that mention the same destination hosts.
- Generates a **vendor-specific rollback plan**.
- Posts a formatted **CAB comment** to the ticket and stores the result as an issue property.

The scoring is code, not a language model: the same ticket always gets the same
score. Rovo explains the result; it never invents it.

## Three ways to use it

| Surface | Module | Who it's for |
|---|---|---|
| **ChangeShield CAB Reviewer** agent in Rovo Chat / on the ticket | `rovo:agent` + `action` | CAB members and change managers |
| **ChangeShield MCP** tools in Rovo Studio agents and third-party MCP clients (Claude, Cursor, VS Code) | `rovo:mcp` | Network engineers drafting changes from their IDE or terminal |
| **ChangeShield CAB Review** issue panel | `jira:issuePanel` (UI Kit) | Anyone who prefers a button to a chat |

Plus an open-source **`SKILL.md`** (`skills/network-change-review/`) that teaches
any agent how to use the tools well. It can be bundled as a `rovo:skill` (EAP)
or added to a third-party agent.

## Architecture

```
 Jira / JSM change ticket ─┐
 Confluence policy page ───┼─► Forge functions (asUser) ─► Rule parser ─► Risk engine ─► Review
 Past incidents (JQL) ─────┘                                (PAN-OS,        (deterministic   │
                                                             Cisco, RULE:)   checks + score)  │
                                                                                              ▼
        Rovo agent ◄── actions ──► rovo:mcp tools ──► mcp.atlassian.com/forge/<appId>   Comment (ADF)
        Issue panel ◄── resolver                                                         + issue property
```

```
src/
  index.js              Action handlers + issue panel resolver
  atlassian.js          Jira / Confluence REST calls (all asUser)
  review.js             Orchestration, agent payload, ADF comment, issue property
  text.js               ADF and Confluence storage → text
  analyzer/
    ruleParser.js       PAN-OS / Cisco / RULE: → normalised rules
    riskEngine.js       Checks, scoring, shadowing, rollback plan
    policy.js           Confluence policy directives + baseline
    cidr.js             IPv4 CIDR maths
  frontend/index.jsx    UI Kit issue panel
skills/network-change-review/   SKILL.md + references (open source)
demo-data/              Confluence policy page + demo tickets with expected results
test/                   17 unit tests (node --test)
```

## Setup (developer)

Prerequisites: Node.js 20+, an Atlassian API token, and the Codegeist demo site.

```bash
npm install -g @forge/cli
forge login                      # Atlassian email + API token
forge site provision             # your free Codegeist dev site (90 days)

git clone <this repo> && cd changeshield
npm install
npm test                         # 17 analyzer tests
forge register                   # writes your real app id into manifest.yml
forge lint
forge deploy -e development
forge install --demo-site -p Jira
forge install --demo-site -p Confluence   # lets the app read the policy page
```

Optional:

```bash
# Use a different Confluence page title for the policy
forge variables set POLICY_PAGE_TITLE "Firewall Standard v3"
forge deploy -e development

# Live logs while testing
forge logs -e development --since 15m
forge tunnel
```

Then load the demo data: create the Confluence page from
`demo-data/policy-page.md` and the tickets in `demo-data/tickets.md`.

### Optional: rovo:skill (EAP)

`rovo:skill` can only be deployed to development environments during the EAP.
`manifest.skill-eap.yml` is a validated variant that adds it:

```bash
cp manifest.yml manifest.prod.yml && cp manifest.skill-eap.yml manifest.yml
forge deploy -e development
# restore before production deploys / the judges' installation link:
cp manifest.prod.yml manifest.yml
```

Keep the app id line identical in both files after `forge register`.

### Connect an external MCP client

1. Atlassian Administration → Apps → Sites → your site → Connected apps → ChangeShield → enable external MCP tools.
2. Add the remote MCP server `https://mcp.atlassian.com/forge/<appId>` to your client, where `<appId>` is the UUID after `ari:cloud:ecosystem::app/` in `manifest.yml`.
3. Optionally add `skills/network-change-review/SKILL.md` to the client's skills.

Known Preview limitation: `asUser()` calls from third-party clients need the
user to have a consent entry under Connected apps. Open the app once in Jira
first.

## Writing your policy page

See `skills/network-change-review/references/policy-directives.md`. One
directive per line, reasons after `--`:

```
DENY-PORT tcp/3389 FROM untrust -- RDP must never be exposed to the internet
SENSITIVE-NET 10.60.0.0/16 PCI -- Cardholder data environment
MIN-SOURCE-PREFIX 20
REQUIRE-LOGGING
```

## Security and privacy

- Every Jira and Confluence call runs `asUser()`: ChangeShield only sees what the invoking user can see.
- No data leaves Atlassian. No external egress, no third-party LLM, no storage outside the issue property it writes.
- `post-cab-review` is a `CREATE` action, so Rovo asks for confirmation and automation-triggered agents cannot call it.
- Scopes: `read:jira-work`, `write:jira-work`, `search:confluence`, `read:page:confluence`.

## Limitations

- IPv4 only. Named address/service objects are reported as "could not be expanded" rather than guessed.
- PAN-OS parsing covers security rules (`set rulebase security rules ...`), not NAT or decryption policy.
- Cisco direction is inferred from ACL names (`OUTSIDE`, `INTERNET`, `UNTRUST`, `WAN`) when no zone is given.

## License

MIT
