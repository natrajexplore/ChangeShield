# Codegeist 2026 build plan: ChangeShield

Deadline: **Tue Dec 22, 2026, 12:00 PM PT = Wed Dec 23, 01:30 AM IST.**
Target submission: **Sat Dec 19 IST** (3-day buffer).

## Eligibility checklist (Official Rules §3, §4)

- [x] Age of majority, resident of India (not an excluded jurisdiction)
- [x] Not an employee/agent of Atlassian or Devpost, and not a judge
- [ ] Confirm Cognizant's moonlighting / IP-assignment policy allows a personal
      hackathon entry that you **solely own** (§4 "Submission ownership")
- [ ] Build on personal time and equipment, with no client or employer configs, IPs or data
      (all demo data uses RFC 5737 and private ranges)
- [ ] Register on codegeist2026.devpost.com ("Join Hackathon")
- [ ] Atlassian developer account + API token

## Timeline (IST)

| Dates | Milestone | Done when |
|---|---|---|
| Nov 14–16 | Environment set up (Kit step 1); `forge register`, `forge deploy`, install on demo site (Jira + Confluence) | Agent answers on the demo site |
| **Nov 17, 10:30 PM** | Live Build Session (Forge + Rovo) | Questions asked about rovo:mcp distribution and EAP modules |
| Nov 17–23 | Load demo data; tune agent prompt; test MCP from Rovo Studio + Claude/VS Code; fix parser edge cases found on real tickets | All demo expectations met on the live site |
| Nov 24–Dec 4 | **Kiroween focus (due Dec 4).** Codegeist: light polish only | – |
| Dec 5–12 | Panel UX polish; error states; production deploy; **installation link**; install on a second clean site as a "judge" | Fresh-site test passes using only JUDGE_TESTING.md |
| Dec 13–16 | Record and edit video (VIDEO_SCRIPT.md); upload public to YouTube | Under 5:00, public |
| Dec 17–18 | Devpost draft from DEVPOST_SUBMISSION.md; GitHub repo public; screenshots | Draft saved |
| **Dec 19** | **Submit** | Confirmation email |
| Through Feb 15, 2027 | Keep the production deployment and installation link alive; don't push breaking changes | – |

Note your December certification plans when scheduling Dec 5–18.

## Production / installation link steps

```bash
forge deploy -e production
forge install -e production --site <your-site>.atlassian.net -p Jira
# Developer console → your app → Distribution → Share → generate installation link
```

Docs: https://developer.atlassian.com/platform/forge/distribute-your-apps/#start-sharing-your-app

Use `manifest.yml` (without `rovo:skill`) for production. `rovo:skill` is EAP
and development-only, and keeping it out keeps the judges' link working.

## Risks

| Risk | Mitigation |
|---|---|
| `rovo:mcp` is Preview; external MCP needs admin enablement | Judge guide covers both Rovo Studio (no admin step) and external clients |
| Judges' site lacks JSM "Change" / "Incident" types | Works with any issue type; incident search falls back automatically |
| Confluence install missed by judges | Policy falls back to baseline and says so; guide tells them to install in Confluence |
| Time conflict with Kiroween and certs | Core is already built and tested; Dec 5–18 is polish, video and docs |
