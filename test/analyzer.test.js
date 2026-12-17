const test = require('node:test');
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const { parseRules } = require('../src/analyzer/ruleParser');
const { analyze, indicators } = require('../src/analyzer/riskEngine');
const { parsePolicy } = require('../src/analyzer/policy');
const { contains, overlaps, prefixOf } = require('../src/analyzer/cidr');
const { reviewIssue, reviewText, reviewPastedRules, forAgent, toAdf, toProperty } = require('../src/review');
const { adfToText, storageToText } = require('../src/text');

const checks = (r) => r.findings.map((f) => f.check);

test('cidr helpers', () => {
  assert.equal(contains('10.0.0.0/8', '10.50.1.10/32'), true);
  assert.equal(contains('10.50.1.0/24', '10.50.2.1/32'), false);
  assert.equal(overlaps('10.60.0.0/16', '10.60.5.0/24'), true);
  assert.equal(prefixOf('any'), 0);
  assert.equal(prefixOf('web-servers'), null);
});

test('parses PAN-OS set commands with lists and app-default', () => {
  const { rules } = parseRules(
    'set rulebase security rules "Allow SSH" from untrust to dmz source any destination 10.50.1.10 application ssh service application-default action allow',
  );
  assert.equal(rules.length, 1);
  const r = rules[0];
  assert.equal(r.vendor, 'paloalto');
  assert.equal(r.name, 'Allow SSH');
  assert.equal(r.fromZone, 'untrust');
  assert.deepEqual(r.destinations, ['10.50.1.10/32']);
  assert.deepEqual(r.services, [{ protocol: 'tcp', from: 22, to: 22 }]);

  const multi = parseRules(
    'set rulebase security rules web from [ untrust ] to dmz source [ 203.0.113.0/24 198.51.100.7 ] destination 10.50.1.20 application any service [ service-https tcp-8443 ] action allow',
  ).rules[0];
  assert.deepEqual(multi.sources, ['203.0.113.0/24', '198.51.100.7/32']);
  assert.equal(multi.services.length, 2);
});

test('parses Cisco ASA and IOS ACLs including masks, wildcards and port names', () => {
  const { rules } = parseRules([
    'access-list OUTSIDE_IN extended permit tcp any host 10.50.1.10 eq 22 log',
    'access-list 101 permit tcp 10.0.0.0 0.255.255.255 host 10.60.1.5 range 1000 2000',
    ' 20 permit tcp 192.168.10.0 255.255.255.0 host 10.70.1.1 eq telnet',
  ].join('\n'));
  assert.equal(rules.length, 3);
  assert.equal(rules[0].fromZone, 'untrust');
  assert.equal(rules[0].logging, true);
  assert.deepEqual(rules[1].sources, ['10.0.0.0/8']);
  assert.deepEqual(rules[1].services, [{ protocol: 'tcp', from: 1000, to: 2000 }]);
  assert.deepEqual(rules[2].sources, ['192.168.10.0/24']);
  assert.deepEqual(rules[2].services, [{ protocol: 'tcp', from: 23, to: 23 }]);
});

test('parses canonical RULE: lines and ignores prose', () => {
  const { rules, skipped } = parseRules([
    'Please open the following for the vendor:',
    '- RULE: name=vendor-api action=allow src=198.51.100.0/24 dst=10.50.2.15 port=tcp/443 from=untrust to=dmz log=yes',
    'We will allow any traffic from 10.1.1.1 later',
  ].join('\n'));
  assert.equal(rules.length, 1);
  assert.equal(rules[0].logging, true);
  assert.equal(skipped.length, 1);
});

test('any/any/any from untrust is critical and rejected', () => {
  const r = reviewText('RULE: name=bad action=allow src=any dst=any port=any from=untrust to=trust');
  assert.equal(r.level, 'Critical');
  assert.ok(checks(r).includes('ANY_SOURCE_INBOUND'));
  assert.ok(checks(r).includes('ANY_DESTINATION'));
  assert.ok(checks(r).includes('ANY_SERVICE'));
  assert.match(r.recommendation, /Reject/);
});

test('tight inbound HTTPS rule scores low', () => {
  const r = reviewText('RULE: name=ok action=allow src=198.51.100.0/24 dst=10.50.2.15 port=tcp/443 from=untrust to=dmz log=yes');
  assert.equal(r.level, 'Low');
  assert.equal(r.findings.length, 0);
});

test('RDP from internet flagged high, aggregated per rule', () => {
  const r = reviewText('RULE: name=rdp action=allow src=any dst=10.50.1.30 port=tcp/3389-3390 from=untrust to=dmz');
  const risky = r.findings.filter((f) => f.check === 'RISKY_PORT');
  assert.equal(risky.length, 1);
  assert.equal(risky[0].severity, 'high');
});

test('policy directives drive violations, sensitive nets and prefix limits', () => {
  const policy = parsePolicy([
    'Intro text that is ignored',
    'DENY-PORT tcp/3389 FROM untrust -- RDP must never be exposed to the internet',
    'SENSITIVE-NET 10.60.0.0/16 PCI -- Cardholder data environment',
    'MIN-SOURCE-PREFIX 20',
    'REQUIRE-LOGGING',
  ].join('\n'), 'Confluence: Network Security Change Policy');
  assert.equal(policy.denyPorts.length, 1);
  const { rules } = parseRules([
    'RULE: name=rdp action=allow src=203.0.113.0/24 dst=10.50.1.30 port=tcp/3389 from=untrust to=dmz',
    'RULE: name=pci action=allow src=172.16.0.0/12 dst=10.60.1.5 port=tcp/1433 from=untrust to=pci',
  ].join('\n'));
  const r = analyze(rules, { policy });
  const c = checks(r);
  assert.ok(c.includes('POLICY_VIOLATION'));
  assert.ok(c.includes('SENSITIVE_DESTINATION'));
  assert.ok(c.includes('BROAD_SOURCE'));
  assert.ok(c.includes('NO_LOGGING'));
  assert.match(r.recommendation, /violates network security policy/);
  const v = r.findings.find((f) => f.check === 'POLICY_VIOLATION');
  assert.equal(v.policyClause, 'DENY-PORT tcp/3389 FROM untrust');
});

test('policy reasons split on the dashes Confluence autoformats "--" into', () => {
  for (const sep of ['--', '\u2013', '\u2014']) {
    const p = parsePolicy([
      `DENY-PORT tcp/23 FROM any ${sep} Telnet is banned`,
      `SENSITIVE-NET 10.60.0.0/16 PCI ${sep} Cardholder data -- owner sign-off`,
      `UNTRUSTED-ZONES untrust,partner ${sep} Zones we do not control`,
    ].join('\n'), 'x');
    assert.deepEqual(p.denyPorts, [{ protocol: 'tcp', port: 23, fromZone: 'any', reason: 'Telnet is banned' }]);
    assert.deepEqual(p.sensitiveNets, [{ cidr: '10.60.0.0/16', label: 'PCI', reason: 'Cardholder data -- owner sign-off' }]);
    assert.deepEqual(p.untrustedZones, ['untrust', 'partner']);
  }
});

test('policy reasons split when Confluence storage encodes the dash as an entity', () => {
  for (const entity of ['&ndash;', '&mdash;']) {
    const p = parsePolicy(storageToText(`<p>SENSITIVE-NET 10.60.0.0/16 PCI ${entity} Cardholder data</p>`), 'x');
    assert.deepEqual(p.sensitiveNets, [{ cidr: '10.60.0.0/16', label: 'PCI', reason: 'Cardholder data' }]);
  }
});

test('policy page without directives falls back to baseline', () => {
  const p = parsePolicy('Just prose, no directives', 'x');
  assert.match(p.source, /baseline/);
});

test('detects shadowed and redundant rules', () => {
  const r = reviewText([
    'RULE: name=wide action=allow src=10.0.0.0/8 dst=10.50.1.0/24 port=tcp/443 from=trust to=dmz log=yes',
    'RULE: name=narrow action=allow src=10.1.1.0/24 dst=10.50.1.10 port=tcp/443 from=trust to=dmz log=yes',
    'RULE: name=block action=deny src=10.2.0.0/16 dst=10.50.1.10 port=tcp/443 from=trust to=dmz',
  ].join('\n'));
  const c = checks(r);
  assert.ok(c.includes('REDUNDANT_RULE'));
  assert.ok(c.includes('SHADOWED_CONFLICT'));
});

test('ticket checks: missing rollback, temporary without expiry, no rules', () => {
  const { rules } = parseRules('RULE: name=t action=allow src=198.51.100.9 dst=10.50.1.10 port=tcp/22 from=untrust to=dmz');
  const r = analyze(rules, { ticket: { summary: 'Temporary vendor SSH access for 2 weeks', description: '' } });
  assert.ok(checks(r).includes('NO_ROLLBACK_PLAN'));
  assert.ok(checks(r).includes('TEMPORARY_NO_EXPIRY'));

  const withExpiry = analyze(rules, {
    ticket: { summary: 'Temporary vendor SSH', description: 'Rollback: delete rule. Expiry: 2026-12-31' },
  });
  assert.ok(!checks(withExpiry).includes('NO_ROLLBACK_PLAN'));
  assert.ok(!checks(withExpiry).includes('TEMPORARY_NO_EXPIRY'));

  const none = analyze([], { ticket: { summary: 'x', description: 'no rules here' } });
  assert.deepEqual(checks(none), ['NO_RULES']);
});

test('rollback plan is vendor specific', () => {
  const r = reviewText([
    'set rulebase security rules web from untrust to dmz source 198.51.100.0/24 destination 10.50.1.20 application ssl service application-default action allow',
    'access-list OUTSIDE_IN extended permit tcp 198.51.100.0 255.255.255.0 host 10.50.1.21 eq 443',
  ].join('\n'));
  assert.match(r.rollback, /delete rulebase security rules "web"/);
  assert.match(r.rollback, /no access-list OUTSIDE_IN extended permit tcp/);
  assert.match(r.rollback, /commit/);
  assert.match(r.rollback, /write memory/);
  // Each platform is one contiguous, pasteable block: PAN-OS commands never sit between Cisco ones.
  const [pan, cisco] = r.rollback.split('\n\n');
  assert.match(pan, /^# Palo Alto[\s\S]*save config[\s\S]*delete rulebase[\s\S]*commit/);
  assert.doesNotMatch(pan, /access-list|write memory|copy running-config/);
  assert.match(cisco, /^! Cisco[\s\S]*copy running-config[\s\S]*no access-list[\s\S]*write memory/);
  assert.doesNotMatch(cisco, /rulebase|commit/);
});

test('scoring is deterministic', () => {
  const text = 'RULE: name=a action=allow src=any dst=10.50.1.10 port=tcp/22 from=untrust to=dmz';
  assert.deepEqual(reviewText(text).findings, reviewText(text).findings);
});

test('indicators pick destination hosts and small subnets only', () => {
  const { rules } = parseRules([
    'RULE: action=allow src=any dst=10.50.1.10 port=tcp/22 from=untrust',
    'RULE: action=allow src=any dst=10.0.0.0/8 port=tcp/22 from=untrust',
  ].join('\n'));
  assert.deepEqual(indicators(rules), ['10.50.1.10']);
});

test('text converters', () => {
  const adf = {
    type: 'doc',
    content: [
      { type: 'paragraph', content: [{ type: 'text', text: 'Line one' }] },
      { type: 'codeBlock', content: [{ type: 'text', text: 'RULE: action=allow src=any dst=any port=any' }] },
    ],
  };
  assert.equal(adfToText(adf), 'Line one\nRULE: action=allow src=any dst=any port=any');
  assert.equal(storageToText('<p>DENY-PORT tcp/23 FROM any -- Telnet &amp; FTP</p><p>REQUIRE-LOGGING</p>'),
    'DENY-PORT tcp/23 FROM any -- Telnet & FTP\nREQUIRE-LOGGING');
});

test('full review flow with mocked Atlassian APIs', async () => {
  const deps = {
    getIssue: async (key) => ({
      key,
      summary: 'Open SSH to bastion for vendor (temporary)',
      description: 'RULE: name=vendor-ssh action=allow src=any dst=10.50.1.10 port=tcp/22 from=untrust to=dmz',
    }),
    getPolicyPage: async () => ({
      title: 'Network Security Change Policy',
      url: '/spaces/SEC/pages/1',
      text: 'DENY-PORT tcp/22 FROM untrust -- SSH only via VPN',
    }),
    findRelatedIncidents: async (ind) => (ind.includes('10.50.1.10')
      ? [{ key: 'ITSM-7', summary: 'Brute force on 10.50.1.10', status: 'Resolved' }] : []),
  };
  const review = await reviewIssue('ITSM-42', deps);
  assert.equal(review.issueKey, 'ITSM-42');
  assert.equal(review.relatedIncidents[0].key, 'ITSM-7');
  assert.ok(checks(review).includes('POLICY_VIOLATION'));
  assert.match(review.policySource, /Confluence/);

  const agent = forAgent(review);
  assert.match(agent.verdict, /risk \(score \d+\/100\)/);
  assert.ok(agent.findings.length > 0);

  const adf = toAdf(review, 'Discussed with vendor');
  assert.equal(adf.type, 'doc');
  assert.ok(adf.content.some((n) => n.type === 'codeBlock'));
  assert.ok(JSON.stringify(toProperty(review)).length < 32000);
});

test('review survives Confluence and incident lookup failures', async () => {
  const review = await reviewIssue('ITSM-1', {
    getIssue: async () => ({ key: 'ITSM-1', summary: 's', description: 'RULE: action=allow src=10.1.1.0/24 dst=10.2.2.2 port=tcp/443 from=trust to=dmz\nRollback: remove' }),
    getPolicyPage: async () => { throw new Error('403'); },
    findRelatedIncidents: async () => { throw new Error('500'); },
  });
  assert.match(review.policySource, /baseline/);
  assert.deepEqual(review.relatedIncidents, []);
});

test('pasted rules are checked against the Confluence policy page', async () => {
  const text = [
    'access-list 101 permit tcp 10.0.0.0 0.255.255.255 host 10.70.1.5 range 1000 5000',
    'RULE: name=wide action=allow src=10.0.0.0/8 dst=10.50.1.0/24 port=tcp/443 from=trust to=dmz log=yes',
    'RULE: name=narrow action=deny src=10.1.1.0/24 dst=10.50.1.10 port=tcp/443 from=trust to=dmz',
  ].join('\n');
  const review = await reviewPastedRules(text, {
    getPolicyPage: async () => ({
      title: 'Network Security Change Policy',
      url: '/spaces/SEC/pages/1',
      text: fs.readFileSync(path.join(__dirname, '../demo-data/policy-page.md'), 'utf8'),
    }),
  });
  assert.match(review.policySource, /Confluence/);
  assert.ok(review.findings.some((f) => f.policyClause === 'MIN-SOURCE-PREFIX 20'));
  assert.ok(review.findings.some((f) => /OT/.test(f.title)), 'flags the sensitive OT network');

  const fallback = await reviewPastedRules(text, { getPolicyPage: async () => { throw new Error('403'); } });
  assert.match(fallback.policySource, /baseline/);
  assert.deepEqual(fallback.findings, reviewText(text).findings);
});
