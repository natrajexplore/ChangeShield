/**
 * Network security policy for ChangeShield.
 *
 * Teams keep their policy in a Confluence page (default title:
 * "Network Security Change Policy"). ChangeShield reads machine-readable lines
 * from that page, one directive per line, anywhere on the page:
 *
 *   DENY-PORT tcp/23 FROM any -- Telnet is prohibited on all segments
 *   DENY-PORT tcp/3389 FROM untrust -- RDP must never be exposed to the internet
 *   SENSITIVE-NET 10.60.0.0/16 PCI -- Cardholder data environment
 *   MIN-SOURCE-PREFIX 16 -- Inbound sources broader than /16 need CISO sign-off
 *   REQUIRE-LOGGING -- Every allow rule must log at session end
 *   REQUIRE-EXPIRY-FOR-TEMPORARY -- Temporary rules need an expiry date
 *   UNTRUSTED-ZONES untrust,internet,outside,guest
 *
 * Anything after "--" is the human-readable reason quoted back in findings.
 * Confluence autoformats a typed "--" into an en or em dash, so those work too.
 */

const DEFAULT_POLICY = {
  source: 'ChangeShield baseline (no Confluence policy page found)',
  denyPorts: [
    { protocol: 'tcp', port: 23, fromZone: 'any', reason: 'Telnet sends credentials in cleartext' },
  ],
  sensitiveNets: [],
  minSourcePrefix: 16,
  requireLogging: false,
  requireExpiryForTemporary: true,
  untrustedZones: ['untrust', 'internet', 'outside', 'wan', 'guest', 'external'],
};

const REASON_SEPARATOR = /--|[\u2013\u2014]/;

function splitReason(line) {
  const m = REASON_SEPARATOR.exec(line);
  return m ? [line.slice(0, m.index).trim(), line.slice(m.index + m[0].length).trim()] : [line.trim(), ''];
}

/** Parse policy directives from plain text. Returns a policy merged over the baseline. */
function parsePolicy(text, sourceLabel) {
  const policy = {
    ...DEFAULT_POLICY,
    source: sourceLabel || 'Confluence policy page',
    denyPorts: [],
    sensitiveNets: [],
    clauses: [],
  };
  let directives = 0;
  for (const raw of String(text || '').split(/\r?\n/)) {
    const [body, reason] = splitReason(raw.replace(/^[\s*\-•]+/, ''));
    const t = body.split(/\s+/);
    const cmd = (t[0] || '').toUpperCase();
    if (cmd === 'DENY-PORT' && t[1]) {
      const [protocol, port] = t[1].toLowerCase().split('/');
      const fromIdx = t.findIndex((x) => x.toUpperCase() === 'FROM');
      policy.denyPorts.push({
        protocol,
        port: Number(port),
        fromZone: fromIdx > -1 && t[fromIdx + 1] ? t[fromIdx + 1].toLowerCase() : 'any',
        reason,
      });
      directives += 1;
    } else if (cmd === 'SENSITIVE-NET' && t[1]) {
      policy.sensitiveNets.push({ cidr: t[1], label: t.slice(2).join(' ') || 'sensitive', reason });
      directives += 1;
    } else if (cmd === 'MIN-SOURCE-PREFIX' && t[1]) {
      policy.minSourcePrefix = Number(t[1]);
      directives += 1;
    } else if (cmd === 'REQUIRE-LOGGING') {
      policy.requireLogging = true;
      directives += 1;
    } else if (cmd === 'REQUIRE-EXPIRY-FOR-TEMPORARY') {
      policy.requireExpiryForTemporary = true;
      directives += 1;
    } else if (cmd === 'UNTRUSTED-ZONES' && t[1]) {
      policy.untrustedZones = t.slice(1).join(',').split(',').map((z) => z.trim().toLowerCase()).filter(Boolean);
      directives += 1;
    } else {
      continue;
    }
    policy.clauses.push(raw.trim());
  }
  if (directives === 0) return { ...DEFAULT_POLICY, source: `${DEFAULT_POLICY.source}; page had no directives` };
  if (policy.denyPorts.length === 0) policy.denyPorts = DEFAULT_POLICY.denyPorts;
  return policy;
}

module.exports = { DEFAULT_POLICY, parsePolicy };
