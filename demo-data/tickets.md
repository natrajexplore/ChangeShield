# Demo tickets

Create these in a Jira Service Management project (or any Jira project). Use the
**Change** issue type if your project has it, otherwise Task. Put the text under
"Description" into the issue description exactly as shown. IP addresses use
RFC 5737 documentation ranges and private ranges only.

---

## Ticket A: Critical (rejected)

**Summary:** Temporary vendor access to DMZ bastion and legacy switch

**Description:**

```
Vendor Acme Networks needs temporary access for 2 weeks to troubleshoot.

set rulebase security rules "Vendor-SSH" from untrust to dmz source any destination 10.50.1.10 application ssh service application-default action allow
access-list OUTSIDE_IN extended permit tcp any host 10.50.1.25 eq 23
```

**Expected:** Critical, score 100, "Reject: violates network security policy".
Findings include the Telnet policy violation, any-source SSH from untrust,
missing rollback plan, temporary access without expiry, and no logging.

---

## Ticket B: Medium (approve with conditions)

**Summary:** Allow partner API sync to PCI tokenisation service

**Description:**

```
Partner FinCo calls our tokenisation API.

RULE: name=finco-api action=allow src=198.51.100.0/24 dst=10.60.4.20 port=tcp/443 from=partner to=pci log=yes

Rollback: remove rule finco-api and confirm zero hit count.
```

**Expected:** Medium, score 20, "Approve with conditions". One high-severity
finding: the destination is in the PCI network and the source zone (partner) is
untrusted. Rollback present, logging on, so no hygiene findings.

---

## Ticket C: Low (standard change)

**Summary:** Publish marketing site HTTPS from CDN ranges

**Description:**

```
set rulebase security rules "CDN-HTTPS" from untrust to dmz source [ 203.0.113.0/24 198.51.100.64/26 ] destination 10.50.2.15 application ssl service application-default action allow log-end yes

Rollback: delete rulebase security rules "CDN-HTTPS" and commit.
```

**Expected:** Low, no findings, "Approve as a standard change".

---

## Ticket D: Past incident (for the "related incidents" check)

Create this one first. Use the **Incident** issue type if available.

**Summary:** Brute-force SSH attempts against DMZ bastion 10.50.1.10

**Description:** `SIEM alert: 4,000 failed SSH logins on 10.50.1.10 from multiple internet IPs. Blocked at the edge.`

**Expected:** Reviewing Ticket A lists this incident under "Related incidents".

---

## Paste-only test (no ticket needed)

Ask the agent: *"Analyze these rules"* and paste:

```
access-list 101 permit tcp 10.0.0.0 0.255.255.255 host 10.70.1.5 range 1000 5000
RULE: name=wide action=allow src=10.0.0.0/8 dst=10.50.1.0/24 port=tcp/443 from=trust to=dmz log=yes
RULE: name=narrow action=deny src=10.1.1.0/24 dst=10.50.1.10 port=tcp/443 from=trust to=dmz
```

**Expected:** High, score 53. Wide port range and high-risk database/RDP ports
inside it, a source broader than /20, the sensitive OT network, logging missing,
and the deny rule (R3) shadowed by the earlier allow (R2). Rollback plan included.
Without the policy page, the built-in baseline gives High, score 43.
