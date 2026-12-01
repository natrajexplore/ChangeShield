# Network Security Change Policy

> Create a Confluence page with exactly this title in any space, and paste the
> content below. ChangeShield reads the directive lines; the prose is for humans.

## Purpose

All firewall and ACL changes to production must be reviewed against this policy
before they reach the Change Advisory Board (CAB).

## Prohibited services

DENY-PORT tcp/23 FROM any -- Telnet sends credentials in cleartext and is banned on all segments
DENY-PORT tcp/21 FROM untrust -- FTP from the internet is prohibited; use SFTP via the file gateway
DENY-PORT tcp/3389 FROM untrust -- RDP must never be exposed to the internet; use the ZTNA broker
DENY-PORT tcp/445 FROM untrust -- SMB from the internet is prohibited

## Sensitive networks

SENSITIVE-NET 10.60.0.0/16 PCI -- Cardholder data environment; changes need PCI owner sign-off
SENSITIVE-NET 10.70.0.0/16 OT -- Plant OT network; changes need OT security sign-off

## Rule hygiene

MIN-SOURCE-PREFIX 20 -- Inbound sources broader than /20 need CISO approval
REQUIRE-LOGGING -- Every allow rule must log at session end and forward to the SIEM
REQUIRE-EXPIRY-FOR-TEMPORARY -- Temporary access must state an expiry date
UNTRUSTED-ZONES untrust,internet,outside,guest,partner
