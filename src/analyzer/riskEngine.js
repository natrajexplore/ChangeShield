/**
 * ChangeShield risk engine: deterministic checks over normalised rules.
 * The LLM (Rovo) explains results; it never decides them. Same input → same score.
 */
const { contains, overlaps, prefixOf } = require('./cidr');
const { DEFAULT_POLICY } = require('./policy');

const SEVERITY_WEIGHT = { critical: 40, high: 20, medium: 10, low: 3, info: 0 };
const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low', 'info'];

// Ports that should rarely be reachable from broad or untrusted sources
const RISKY_PORTS = {
  21: 'FTP (cleartext)', 22: 'SSH (management)', 23: 'Telnet (cleartext)',
  135: 'MS-RPC', 139: 'NetBIOS', 161: 'SNMP', 445: 'SMB', 1433: 'MS SQL',
  1521: 'Oracle DB', 3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL',
  5900: 'VNC', 6379: 'Redis', 9200: 'Elasticsearch', 27017: 'MongoDB',
};

const isAnyService = (s) => s.protocol === 'any' || (s.from <= 0 && s.to >= 65535);
const portInService = (port, protocol, s) =>
  (s.protocol === 'any' || s.protocol === protocol || s.protocol === 'ip') && s.from <= port && s.to >= port;

function zoneIsUntrusted(zone, policy) {
  if (!zone) return null; // unknown
  return zone.split(',').some((z) => policy.untrustedZones.includes(z.trim().toLowerCase()));
}

/** Is the rule reachable from untrusted networks? true / false / null (unknown). */
function inboundFromUntrusted(rule, policy) {
  const z = zoneIsUntrusted(rule.fromZone, policy);
  if (z !== null) return z;
  return null;
}

function makeFinding(rule, check, severity, title, detail, fix, policyClause) {
  return {
    ruleId: rule ? rule.id : null,
    ruleName: rule ? rule.name : null,
    check,
    severity,
    title,
    detail,
    fix,
    policyClause: policyClause || null,
  };
}

function servicesCover(a, b) {
  return b.every((sb) => a.some((sa) =>
    (sa.protocol === 'any' || sa.protocol === sb.protocol || sa.protocol === 'ip')
    && sa.from <= sb.from && sa.to >= sb.to));
}

function listCovers(a, b) {
  return b.every((x) => a.some((y) => y === 'any' || contains(y, x)));
}

function ruleCovers(earlier, later) {
  const zoneOk = (ze, zl) => !ze || ze === 'any' || ze === zl;
  return zoneOk(earlier.fromZone, later.fromZone)
    && zoneOk(earlier.toZone, later.toZone)
    && listCovers(earlier.sources, later.sources)
    && listCovers(earlier.destinations, later.destinations)
    && servicesCover(earlier.services, later.services);
}

function checkRule(rule, policy, findings) {
  if (rule.action !== 'allow') return;
  const untrusted = inboundFromUntrusted(rule, policy);
  const anySrc = rule.sources.includes('any');
  const anyDst = rule.destinations.includes('any');
  const anySvc = rule.services.some(isAnyService);
  const zoneLabel = rule.fromZone ? `from zone "${rule.fromZone}"` : 'with no source zone stated';

  // C1 any source
  if (anySrc) {
    if (untrusted !== false) {
      const sev = anyDst || anySvc ? 'critical' : 'high';
      findings.push(makeFinding(rule, 'ANY_SOURCE_INBOUND', sev,
        'Any source allowed from untrusted or unknown zone',
        `Rule allows source "any" ${zoneLabel}, exposing ${rule.destinations.join(', ')} to the internet or an untrusted segment.`,
        'Restrict the source to the specific partner, VPN pool or jump-host CIDRs that need access.'));
    } else {
      findings.push(makeFinding(rule, 'ANY_SOURCE_INTERNAL', 'medium',
        'Any internal source allowed',
        `Rule allows source "any" ${zoneLabel}. Every internal host, including compromised ones, can reach the destination.`,
        'Limit the source to the application tier or user groups that need access (least privilege).'));
    }
  }

  // C2 any destination
  if (anyDst) {
    findings.push(makeFinding(rule, 'ANY_DESTINATION', 'high',
      'Any destination allowed',
      'Rule allows traffic to destination "any", so it cannot be tied to a specific service owner.',
      'Replace "any" with the exact server addresses or address group of the service.'));
  }

  // C3 any / wide service
  if (anySvc) {
    findings.push(makeFinding(rule, 'ANY_SERVICE', 'high',
      'Any port / service allowed',
      'Rule allows all ports and protocols, which defeats port-based segmentation.',
      'List only the ports the application uses (for example tcp/443) or use App-ID with application-default.'));
  } else {
    const wide = rule.services.find((s) => s.to - s.from >= 1000);
    if (wide) {
      findings.push(makeFinding(rule, 'WIDE_PORT_RANGE', 'medium',
        'Wide port range',
        `Rule opens ${wide.protocol}/${wide.from}-${wide.to} (${wide.to - wide.from + 1} ports).`,
        'Narrow the range to the ports the vendor documents, or use an application-aware rule.'));
    }
  }

  // C4 risky ports
  const broadSource = anySrc || rule.sources.some((s) => {
    const p = prefixOf(s);
    return p !== null && p < policy.minSourcePrefix;
  });
  if (!anySvc) {
    const hits = [];
    for (const [port, label] of Object.entries(RISKY_PORTS)) {
      const n = Number(port);
      if (!rule.services.some((s) => portInService(n, 'tcp', s) || portInService(n, 'udp', s))) continue;
      const cleartext = n === 23 || n === 21;
      let sev = null;
      if (untrusted === true || (untrusted === null && anySrc)) sev = cleartext ? 'critical' : 'high';
      else if (broadSource || cleartext) sev = 'medium';
      if (sev) hits.push({ n, label, sev, cleartext });
    }
    if (hits.length) {
      const sev = SEVERITY_ORDER.find((s) => hits.some((h) => h.sev === s));
      const list = hits.map((h) => `${h.n} ${h.label}`).join(', ');
      findings.push(makeFinding(rule, 'RISKY_PORT', sev,
        hits.length === 1 ? `${hits[0].label} exposed` : `${hits.length} high-risk ports exposed`,
        `Reachable ${zoneLabel} from ${rule.sources.join(', ')}: ${list}.`,
        hits.some((h) => h.cleartext)
          ? 'Replace cleartext protocols (Telnet/FTP) with SSH/SFTP; publish admin and database ports only via VPN, bastion or ZTNA.'
          : 'Publish this service only through a VPN, bastion or ZTNA broker, and restrict the source to admin networks.'));
    }
  }

  // C5 broad source prefix
  if (!anySrc) {
    for (const s of rule.sources) {
      const p = prefixOf(s);
      if (p !== null && p < policy.minSourcePrefix && untrusted !== false) {
        findings.push(makeFinding(rule, 'BROAD_SOURCE', 'medium',
          'Source network broader than policy allows',
          `Source ${s} is a /${p}; policy minimum for inbound sources is /${policy.minSourcePrefix}.`,
          `Split the source into the specific /${policy.minSourcePrefix} or smaller ranges that need access.`,
          `MIN-SOURCE-PREFIX ${policy.minSourcePrefix}`));
      }
    }
  }

  // C6 sensitive destination
  for (const net of policy.sensitiveNets) {
    if (rule.destinations.some((d) => d === 'any' || overlaps(net.cidr, d))) {
      findings.push(makeFinding(rule, 'SENSITIVE_DESTINATION', untrusted === true ? 'high' : 'medium',
        `Touches sensitive network: ${net.label}`,
        `Destination overlaps ${net.cidr} (${net.label}).${net.reason ? ` Policy: ${net.reason}` : ''}`,
        `Get sign-off from the ${net.label} data owner and confirm compensating controls (IPS, logging).`,
        `SENSITIVE-NET ${net.cidr} ${net.label}`));
    }
  }

  // C7 explicit policy deny-ports
  for (const dp of policy.denyPorts) {
    const hit = rule.services.find((s) => portInService(dp.port, dp.protocol, s));
    if (!hit) continue;
    const zoneMatch = dp.fromZone === 'any'
      || (rule.fromZone && rule.fromZone.toLowerCase().split(',').includes(dp.fromZone))
      || (dp.fromZone === 'untrust' && untrusted === true);
    if (zoneMatch) {
      findings.push(makeFinding(rule, 'POLICY_VIOLATION', 'critical',
        `Policy violation: ${dp.protocol}/${dp.port} is prohibited`,
        `${dp.reason || 'Port is on the deny list'} (applies from zone "${dp.fromZone}").`,
        'Remove this rule or raise a formal policy exception with the security owner.',
        `DENY-PORT ${dp.protocol}/${dp.port} FROM ${dp.fromZone}`));
    }
  }

  // C8 logging
  if (rule.logging === false || (policy.requireLogging && rule.logging !== true)) {
    findings.push(makeFinding(rule, 'NO_LOGGING', 'low',
      'Rule does not log',
      rule.logging === false ? 'Logging is explicitly disabled.' : 'No logging setting found; policy requires logging.',
      'Enable session-end logging and forward to the SIEM (PAN-OS log-end yes / ASA "log").',
      policy.requireLogging ? 'REQUIRE-LOGGING' : null));
  }

  // C12 unresolved objects
  const named = [...rule.sources, ...rule.destinations].filter((a) => a !== 'any' && prefixOf(a) === null);
  if (named.length || rule.unresolved.length) {
    findings.push(makeFinding(rule, 'UNRESOLVED_OBJECTS', 'info',
      'Named objects could not be expanded',
      `ChangeShield cannot see the contents of: ${[...named, ...rule.unresolved].join(', ')}.`,
      'Paste the object definitions (or the resolved CIDRs) into the ticket for a complete review.'));
  }
}

function checkShadowing(rules, findings) {
  for (let i = 0; i < rules.length; i += 1) {
    for (let j = i + 1; j < rules.length; j += 1) {
      if (ruleCovers(rules[i], rules[j])) {
        const conflict = rules[i].action !== rules[j].action;
        findings.push(makeFinding(rules[j], conflict ? 'SHADOWED_CONFLICT' : 'REDUNDANT_RULE',
          conflict ? 'medium' : 'low',
          conflict ? `Shadowed by ${rules[i].id} with the opposite action` : `Redundant: fully covered by ${rules[i].id}`,
          conflict
            ? `${rules[j].id} (${rules[j].action}) will never match because ${rules[i].id} (${rules[i].action}) above it covers the same traffic.`
            : `${rules[j].id} adds nothing because ${rules[i].id} already permits the same traffic.`,
          conflict ? 'Reorder the rules or narrow the earlier rule.' : 'Drop the redundant rule to keep the rulebase clean.'));
      }
    }
  }
}

function checkTicket(ticket, rules, policy, findings) {
  const text = `${ticket.summary || ''}\n${ticket.description || ''}`;
  if (rules.length === 0) {
    findings.push(makeFinding(null, 'NO_RULES', 'info',
      'No firewall rules found in the ticket',
      'ChangeShield looks for PAN-OS "set rulebase security rules", Cisco "access-list"/permit lines, or "RULE:" lines.',
      'Paste the exact rules to be implemented into the ticket description.'));
    return;
  }
  if (!/\b(rollback|roll-back|back-?out|revert)\b/i.test(text)) {
    findings.push(makeFinding(null, 'NO_ROLLBACK_PLAN', 'medium',
      'Ticket has no rollback / back-out plan',
      'CAB cannot approve a change without a documented way to revert it.',
      'Add the rollback section generated below to the ticket.'));
  }
  const temporary = /\b(temporary|temp access|until|for \d+ (days?|weeks?|hours?)|time-bound)\b/i.test(text);
  const hasExpiry = rules.some((r) => r.expiry)
    || /\b(expir\w*|end date|remove (on|by))\b[^\n]{0,40}\d{4}-\d{2}-\d{2}/i.test(text);
  if (policy.requireExpiryForTemporary && temporary && !hasExpiry) {
    findings.push(makeFinding(null, 'TEMPORARY_NO_EXPIRY', 'medium',
      'Temporary access with no expiry date',
      'The ticket describes temporary access but no rule schedule or removal date (YYYY-MM-DD) was found.',
      'Add an expiry date and a PAN-OS schedule object, or a follow-up removal ticket.',
      'REQUIRE-EXPIRY-FOR-TEMPORARY'));
  }
}

function scoreFindings(findings) {
  const score = Math.min(100, findings.reduce((acc, f) => acc + SEVERITY_WEIGHT[f.severity], 0));
  const hasCritical = findings.some((f) => f.severity === 'critical');
  const hasPolicy = findings.some((f) => f.check === 'POLICY_VIOLATION');
  let level = 'Low';
  if (score >= 60) level = 'Critical';
  else if (score >= 35) level = 'High';
  else if (score >= 15) level = 'Medium';
  if (hasCritical && (level === 'Low' || level === 'Medium')) level = 'High';
  const recommendation = {
    Low: 'Approve as a standard change',
    Medium: 'Approve with conditions (address the findings below)',
    High: 'Return to requester for remediation before CAB',
    Critical: 'Reject: remediate critical findings first',
  }[level];
  return { score, level, recommendation: hasPolicy ? 'Reject: violates network security policy (exception required)' : recommendation };
}

/**
 * One contiguous block per platform, so each can be pasted into its own device:
 * backup, the removals, then the save/commit step. Blocks are separated by a blank line.
 */
function rollbackPlan(rules) {
  const pan = rules.filter((r) => r.vendor === 'paloalto');
  const cisco = rules.filter((r) => r.vendor === 'cisco');
  const other = rules.filter((r) => r.vendor !== 'paloalto' && r.vendor !== 'cisco');
  const blocks = [];
  if (pan.length) {
    blocks.push([
      '# Palo Alto (PAN-OS configure mode): take a named config snapshot first',
      'save config to pre-change-backup.xml',
      ...pan.map((r) => `delete rulebase security rules "${r.name}"`),
      'commit description "Rollback ChangeShield-reviewed change"',
    ].join('\n'));
  }
  if (cisco.length) {
    blocks.push([
      '! Cisco ASA/IOS: back up the running config first',
      'copy running-config flash:pre-change-backup.cfg',
      ...cisco.map((r) => `no ${r.raw.replace(/^\d+\s+/, '')}`),
      'write memory',
    ].join('\n'));
  }
  if (other.length) {
    blocks.push(other.map((r) => `# Remove ${r.id} "${r.name}" (${r.fromZone || '?'} -> ${r.toZone || '?'}) from the firewall policy`).join('\n'));
  }
  blocks.push('# Verify: confirm hit counts are zero and the service owner confirms expected state');
  return blocks.join('\n\n');
}

function sortFindings(findings) {
  return findings.sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity));
}

/**
 * Analyse a set of parsed rules (and optional ticket text) against a policy.
 * @returns {{score, level, recommendation, findings, rules, rollback, policySource, counts}}
 */
function analyze(rules, { policy = DEFAULT_POLICY, ticket = null } = {}) {
  const findings = [];
  for (const r of rules) checkRule(r, policy, findings);
  checkShadowing(rules, findings);
  if (ticket) checkTicket(ticket, rules, policy, findings);
  sortFindings(findings);
  const counts = Object.fromEntries(SEVERITY_ORDER.map((s) => [s, findings.filter((f) => f.severity === s).length]));
  return {
    ...scoreFindings(findings),
    counts,
    findings,
    rules: rules.map(({ unresolved, ...r }) => r),
    rollback: rules.length ? rollbackPlan(rules) : '',
    policySource: policy.source,
  };
}

/** Indicators used to look up related incidents (destination hosts and small subnets). */
function indicators(rules) {
  const set = new Set();
  for (const r of rules) {
    for (const d of r.destinations) {
      const p = prefixOf(d);
      if (p !== null && p >= 24) set.add(p === 32 ? d.replace('/32', '') : d);
    }
  }
  return [...set].slice(0, 5);
}

module.exports = { analyze, indicators, ruleCovers, SEVERITY_WEIGHT, RISKY_PORTS };
