# Demo video script (target 4:20, hard limit under 5:00)

Official rules: under 5 minutes, public on YouTube, shows the app working, and
**no third-party trademarks or copyrighted music** without permission.

- No music, or royalty-free only.
- Show firewall syntax as text. Say "two firewall vendors", not the brand names.
- Keep other companies' logos out of shot. The Rovo Studio **Tools** dialog is
  full of them, so never record it.

Demo site tickets: **A** = SECOPS-166, **B** = SECOPS-167, **C** = SECOPS-168,
**D** (past incident) = SECOPS-165. All results below were rehearsed on the live
site on 14 December 2026, except MCP (scene 7, option 1).

## Script

Record the screen first and the voice-over afterwards, so waits can be cut.

| # | Time | Screen | Voice-over (say it naturally, don't read) |
|---|---|---|---|
| 1 | 0:00–0:25 | Ticket A description. Rest the pointer on `source any`, then on `eq 23` | "This change ticket looks routine: temporary vendor access. But it opens SSH from the entire internet, and Telnet to a switch. Tickets like this get approved because the change board has no time to read every rule, line by line." |
| 2 | 0:25–0:45 | Slides `video/01-title.png`, then `video/02-architecture.png` | "ChangeShield connects what Atlassian already knows: the change ticket, your security policy in Confluence, and past incidents. It turns them into a review that's ready for the change board." |
| 3 | 0:45–1:40 | Ticket A → Ask Rovo → ChangeShield CAB Reviewer → "Review the change request on this ticket for CAB". Scroll: verdict, Telnet policy violation, related incident, rollback | "I ask the Rovo agent to review it. Critical, 100 out of 100: reject. It quotes the policy that bans Telnet, finds a past brute-force incident on the same host, and flags that there's no rollback plan and no expiry date. Then it writes the rollback commands for both firewall vendors." |
| 4 | 1:40–2:05 | Type "Post the review to the ticket" → confirmation card → **Confirm selected** → the comment on the ticket | "Nothing is written until I confirm. Now the whole board can see the review on the ticket." |
| 5 | 2:05–2:55 | Ticket B panel: Medium 20. Policy page: delete the `SENSITIVE-NET 10.60.0.0/16 PCI` line, Update. Ticket B → Re-run: Low 0 | "The same engine runs in a panel, with no chat needed. This partner rule reaches the payment network, so it's approved only with conditions. That comes from a plain Confluence page. If I remove the line and run it again, the finding is gone. Security teams own the policy, and the score comes from code, not the AI model, so the same ticket and policy always get the same result." |
| 6 | 2:55–3:15 | Ticket C panel → Run ChangeShield review → Low 0 | "And a clean change doesn't get held up: no findings, approve as a standard change." |
| 7 | 3:15–4:00 | See the two options below | See below |
| 8 | 4:00–4:20 | Ticket A comment, then slide `video/03-end-card.png` | "ChangeShield: fewer risky rules in production, shorter change meetings, and policy that lives where your team already works. Built on Atlassian Forge and Rovo." |

### Scene 7, option 1: MCP (only if the live MCP test has passed)

**Screen:** an external MCP client connected to ChangeShield, shown as a plain
terminal with no logos. Paste the "Paste-only test" rules from
`demo-data/tickets.md`. Result: High, 53/100.

**Voice-over:** "Engineers can check rules before a ticket even exists. ChangeShield
exposes its tools through Rovo MCP, so my own AI assistant can call them. It finds
database ports hidden in a wide range, and a deny rule that never fires because an
earlier rule already allows the traffic. The repo includes an open-source skill
file that teaches any agent how to use it."

### Scene 7, option 2: Rovo Studio (works today)

**Screen:** Rovo Studio → Network Change Assistant → **Test** chat. Paste the same
rules. Result: High, 53/100.

**Voice-over:** "Engineers can check rules before a ticket even exists. ChangeShield's
tools are reusable, so I built my own agent in Rovo Studio and gave it two of them.
It finds database ports hidden in a wide range, and a deny rule that never fires
because an earlier rule already allows the traffic."

Optional extra line: "It even flags our sensitive plant network, straight from the
same Confluence policy."

**Don't say "MCP" in this version.** Studio lists these as connected-app tools, not
as an MCP server. Submit for the **Best Agents** bonus prize, not the MCP one.

## Step by step

### 1. Prepare (10 minutes)

1. Turn on Do Not Disturb, and close chat and email apps.
2. In Chrome, hide the bookmarks bar (Ctrl+Shift+B) and close unrelated tabs.
3. Maximise Chrome. Collapse the left sidebar in Jira and Confluence.
4. Close pop-ups such as "Try Rovo on your phone" and Confluence tips.
5. Check the starting state:
   - Ticket A has no ChangeShield comment.
   - The policy page has the `SENSITIVE-NET 10.60.0.0/16 PCI` line.
   - Ticket B scores Medium 20.
6. In Rovo, pick the **purple** ChangeShield CAB Reviewer before recording. The
   agent is listed twice, and the purple one is the one that was tested.
7. For scene 7 option 2, check that the test chat says "Network Change Assistant",
   not "Untitled Agent".

### 2. Record the screen (one clip per scene)

1. Press **Win+Shift+R** and select the Chrome window. Leave the microphone off.
2. Press **Start**, wait 2 seconds, run the scene, wait 2 seconds, then stop.
3. Save as `scene1.mp4`, `scene3.mp4` and so on. Scene 2 is slides only.
4. Move the pointer slowly. If something goes wrong, redo only that scene.
5. Order matters: record scenes **3 and 4** in one go, because posting depends on
   the review in the same chat.
6. After scene 5, **put the PCI line back** (paste it, or restore the earlier
   version from the page history) and check that Ticket B is Medium 20 again:

   ```
   SENSITIVE-NET 10.60.0.0/16 PCI -- Cardholder data environment; changes need PCI owner sign-off
   ```

### 3. Edit in Clipchamp (about an hour)

1. Create a 16:9 project. Import the clips and the three slides from `video/`.
2. Put everything in scene order. Cut the waits while Rovo is thinking.
3. Zoom in on the important text: the risky rules, the verdict, the confirmation
   card and the score changes.
4. Record the voice-over scene by scene, reading the table above in your own words.
5. Add captions and correct names such as ChangeShield, Rovo, CAB and PCI.
6. Export at **1080p** and check the length is **under 5:00**.

### 4. Upload to YouTube

1. Title: `ChangeShield: AI change review for firewall rules | Codegeist 2026`
2. Description: the tagline from `DEVPOST_SUBMISSION.md` and the GitHub link.
3. Thumbnail: `video/thumbnail-youtube-1280x720.png`.
4. Visibility: **Public**. Unlisted and private videos aren't accepted.
5. Open the link in a private window to check that it plays.
6. Paste the link into the Devpost form and into `DEVPOST_SUBMISSION.md`.

## Final checklist

- [ ] Under 5:00, and YouTube visibility is **Public**
- [ ] No third-party logos, no copyrighted music, no email addresses or tokens on screen
- [ ] Scene 7 is described as an MCP demo only if the live MCP test passed (the slides may still list MCP as a feature)
- [ ] Captions checked
- [ ] PCI line restored on the policy page
- [ ] YouTube link added to Devpost
