# Demo video script (target 4:30, hard limit under 5:00)

Rules from the official rules: under 5 minutes, public on YouTube, shows the app
working, and **no third-party trademarks or copyrighted music** without
permission. Use royalty-free or no music. Show vendor syntax (PAN-OS, Cisco) as
text only, with no vendor logos.

Record at 1080p. Zoom the browser to 125% so text is readable. Hide personal
bookmarks and email.

| Time | Screen | Voice-over (say it naturally, don't read) |
|---|---|---|
| 0:00–0:25 | Ticket A in JSM, zoom on the "any" source and the Telnet line | "This change ticket looks routine: temporary vendor access. It also opens SSH from the entire internet and Telnet to a switch. Tickets like this get approved every week because CAB has no time to read rules line by line." |
| 0:25–0:45 | Title card: ChangeShield, then a simple diagram of ticket + policy page + incidents | "ChangeShield connects the context Atlassian already has: the change ticket, your security policy in Confluence, and past incidents, and turns them into a CAB-ready review." |
| 0:45–1:50 | Rovo Chat → ChangeShield CAB Reviewer → starter "Review the change request on this ticket" | "I ask the agent to review this ticket. It parses the Palo Alto and Cisco rules, scores them, and comes back with Critical, 100 out of 100, reject. It quotes the exact clause from our Confluence policy that bans Telnet, finds a past brute-force incident on the same bastion host, and flags that there's no rollback plan and no expiry for temporary access." Scroll to the rollback block: "And it writes the rollback for both vendors." |
| 1:50–2:10 | Type "post the review to the ticket", confirm, show the comment | "Nothing is written without my confirmation. Now CAB has the full review in the ticket." |
| 2:10–2:40 | Confluence policy page: delete the Telnet DENY-PORT line, re-run | "The policy is just a Confluence page. If I remove the Telnet rule, the next review changes, so security teams own the policy without a config screen. The score comes from code, not the model, so the same ticket always gets the same result." Undo the edit afterwards. |
| 2:40–3:10 | Ticket C → issue panel → Run review → Low, approve. Ticket B → Medium, PCI finding | "Not everyone wants to chat, so the same engine runs in an issue panel. A clean CDN rule is a standard change. A partner rule into the PCI network gets approved with conditions." |
| 3:10–4:00 | Claude / VS Code with ChangeShield MCP connected; paste rules into analyze-rule-text | "Because the actions are exposed through Rovo MCP, engineers can check rules from their own AI tools before they even open a ticket. Here my coding agent calls ChangeShield and finds a deny rule shadowed by an earlier allow, plus database ports hidden in a wide range. The repo includes an open-source SKILL.md so any agent knows how to use these tools." |
| 4:00–4:30 | Back to Ticket A comment, then the end card | "ChangeShield: fewer risky rules reach production, faster CAB meetings, and policy that lives where your team already works. Built on Forge, Rovo and Rovo MCP." |

## Shot checklist
- [ ] Demo data loaded and tested on the same site you record on
- [ ] Ticket D created a few minutes before recording (search indexing)
- [ ] MCP client connected and tested once before recording
- [ ] Captions on (YouTube auto-captions, then correct them)
- [ ] Final length under 5:00, video set to **Public**
