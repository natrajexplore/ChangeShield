# ChangeShield policy directives

ChangeShield reads your security policy from a Confluence page titled
**Network Security Change Policy** (override with
`forge variables set POLICY_PAGE_TITLE "<title>"`). Prose is ignored; only lines
starting with these directives are applied. Text after `--` (or the `–` dash Confluence turns it into) is the reason quoted
back to the reviewer.

| Directive | Example | Effect |
|---|---|---|
| `DENY-PORT <proto>/<port> FROM <zone\|any>` | `DENY-PORT tcp/3389 FROM untrust -- RDP never from internet` | Critical policy violation when an allow rule opens that port from that zone |
| `SENSITIVE-NET <cidr> <label>` | `SENSITIVE-NET 10.60.0.0/16 PCI -- Cardholder data` | Flags rules whose destination overlaps the network |
| `MIN-SOURCE-PREFIX <n>` | `MIN-SOURCE-PREFIX 20` | Flags inbound sources broader than /n |
| `REQUIRE-LOGGING` | `REQUIRE-LOGGING -- log-end on every allow` | Flags allow rules without logging |
| `REQUIRE-EXPIRY-FOR-TEMPORARY` | | Flags "temporary" tickets with no expiry date (YYYY-MM-DD) |
| `UNTRUSTED-ZONES <z1,z2,...>` | `UNTRUSTED-ZONES untrust,internet,guest,partner` | Zones treated as untrusted |

When no page (or no directive) is found, the built-in baseline applies: Telnet
denied everywhere, minimum inbound source prefix /16, expiry required for
temporary access, and untrusted zones `untrust, internet, outside, wan, guest, external`.
