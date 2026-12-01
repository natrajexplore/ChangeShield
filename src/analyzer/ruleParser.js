/**
 * ChangeShield rule parser.
 *
 * Normalises firewall rules from three syntaxes into one shape:
 *   1. Palo Alto PAN-OS:  set rulebase security rules <name> from <z> to <z>
 *                         source <s> destination <d> application <a>
 *                         service <svc> action allow
 *   2. Cisco ASA / IOS:   access-list <acl> extended permit tcp any host 10.1.1.1 eq 22
 *   3. ChangeShield:      RULE: name=web action=allow src=any dst=10.1.1.1/32 port=tcp/443 from=untrust to=dmz
 *
 * Normalised rule:
 * {
 *   id, name, vendor, raw, action: 'allow'|'deny',
 *   fromZone, toZone, sources: [cidr|'any'], destinations: [cidr|'any'],
 *   services: [{ protocol: 'tcp'|'udp'|'icmp'|'ip'|'any', from: n, to: n }],
 *   applications: [string], logging: true|false|null, expiry: string|null
 * }
 */

const WELL_KNOWN_SERVICES = {
  'service-http': [{ protocol: 'tcp', from: 80, to: 80 }],
  'service-https': [{ protocol: 'tcp', from: 443, to: 443 }],
  'application-default': null, // resolved from application, treated as unknown-narrow
};

// Port names used by Cisco ACLs
const CISCO_PORT_NAMES = {
  ftp: 21, ssh: 22, telnet: 23, smtp: 25, domain: 53, www: 80, http: 80,
  pop3: 110, sunrpc: 111, netbios: 139, snmp: 161, https: 443, ldap: 389,
  ldaps: 636, 'sqlnet': 1521, rdp: 3389, smb: 445,
};

// Applications commonly used in PAN-OS rules mapped to the ports they imply
const APP_PORTS = {
  ssh: [{ protocol: 'tcp', from: 22, to: 22 }],
  telnet: [{ protocol: 'tcp', from: 23, to: 23 }],
  'ms-rdp': [{ protocol: 'tcp', from: 3389, to: 3389 }],
  'ms-ds-smb': [{ protocol: 'tcp', from: 445, to: 445 }],
  snmp: [{ protocol: 'udp', from: 161, to: 161 }],
  ftp: [{ protocol: 'tcp', from: 21, to: 21 }],
  'web-browsing': [{ protocol: 'tcp', from: 80, to: 80 }],
  ssl: [{ protocol: 'tcp', from: 443, to: 443 }],
  mysql: [{ protocol: 'tcp', from: 3306, to: 3306 }],
  mssql: [{ protocol: 'tcp', from: 1433, to: 1433 }],
  vnc: [{ protocol: 'tcp', from: 5900, to: 5900 }],
  dns: [{ protocol: 'udp', from: 53, to: 53 }],
};

const ANY_SERVICE = [{ protocol: 'any', from: 0, to: 65535 }];

/** Tokenise a line, keeping [ a b c ] PAN-OS lists and "quoted strings" together. */
function tokenize(line) {
  const tokens = [];
  const re = /\[([^\]]*)\]|"([^"]*)"|(\S+)/g;
  let m;
  while ((m = re.exec(line)) !== null) {
    if (m[1] !== undefined) tokens.push(m[1].trim().split(/\s+/).filter(Boolean));
    else if (m[2] !== undefined) tokens.push(m[2]);
    else tokens.push(m[3]);
  }
  return tokens;
}

const asList = (v) => (Array.isArray(v) ? v : v === undefined ? [] : [v]);

function normaliseAddress(addr) {
  if (!addr) return 'any';
  const a = String(addr).toLowerCase();
  if (a === 'any' || a === 'any4' || a === 'any6' || a === '0.0.0.0/0') return 'any';
  if (/^\d+\.\d+\.\d+\.\d+$/.test(a)) return `${a}/32`;
  return a; // CIDR or named address object
}

/** Convert dotted wildcard/netmask to prefix length. */
function maskToPrefix(mask, isWildcard) {
  const octets = mask.split('.').map(Number);
  if (octets.length !== 4 || octets.some((o) => Number.isNaN(o))) return null;
  let bits = 0;
  for (const o of octets) {
    const v = isWildcard ? 255 - o : o;
    bits += v.toString(2).split('').filter((b) => b === '1').length;
  }
  return bits;
}

function parsePortSpec(spec) {
  // "tcp/22", "udp/1000-2000", "tcp/any", "any", "icmp"
  const s = String(spec).toLowerCase();
  if (s === 'any') return ANY_SERVICE;
  const [proto, ports] = s.includes('/') ? s.split('/') : [s, 'any'];
  if (ports === 'any' || ports === undefined) return [{ protocol: proto, from: 0, to: 65535 }];
  if (ports.includes('-')) {
    const [a, b] = ports.split('-').map(Number);
    return [{ protocol: proto, from: a, to: b }];
  }
  const n = Number(ports) || CISCO_PORT_NAMES[ports];
  return n ? [{ protocol: proto, from: n, to: n }] : [{ protocol: proto, from: 0, to: 65535 }];
}

function parsePanService(svc) {
  const s = svc.toLowerCase();
  if (s === 'any') return ANY_SERVICE;
  if (s in WELL_KNOWN_SERVICES) return WELL_KNOWN_SERVICES[s];
  // service-tcp-22, tcp-8443, svc-udp-1000-2000
  const m = s.match(/(tcp|udp)[-_](\d+)(?:[-_](\d+))?$/);
  if (m) return [{ protocol: m[1], from: Number(m[2]), to: Number(m[3] || m[2]) }];
  return null; // unknown named service object
}

function parsePanOs(line, index) {
  const t = tokenize(line);
  // set rulebase security rules <name> ...   or   set security rules <name> ... (Panorama/vsys variations)
  const rulesIdx = t.findIndex((x) => x === 'rules');
  if (rulesIdx === -1 || rulesIdx + 1 >= t.length) return null;
  const rule = baseRule(index, 'paloalto', line);
  rule.name = asList(t[rulesIdx + 1]).join(' ');
  let services = [];
  for (let i = rulesIdx + 2; i < t.length; i += 1) {
    const key = t[i];
    const val = t[i + 1];
    switch (key) {
      case 'from': rule.fromZone = asList(val).join(','); i += 1; break;
      case 'to': rule.toZone = asList(val).join(','); i += 1; break;
      case 'source': rule.sources = asList(val).map(normaliseAddress); i += 1; break;
      case 'destination': rule.destinations = asList(val).map(normaliseAddress); i += 1; break;
      case 'application': rule.applications = asList(val).map((a) => a.toLowerCase()); i += 1; break;
      case 'service': {
        for (const svc of asList(val)) {
          const parsed = parsePanService(svc);
          if (parsed) services = services.concat(parsed);
          else if (svc !== 'application-default') rule.unresolved.push(`service object "${svc}"`);
        }
        rule.serviceRaw = asList(val);
        i += 1;
        break;
      }
      case 'action': rule.action = /allow/i.test(val) ? 'allow' : 'deny'; i += 1; break;
      case 'log-end': rule.logging = val === 'yes'; i += 1; break;
      case 'log-setting': rule.logging = true; i += 1; break;
      case 'schedule': rule.expiry = asList(val).join(' '); i += 1; break;
      default: break;
    }
  }
  // application-default with a specific app: derive ports from the app
  if (services.length === 0) {
    const appIsAny = rule.applications.length === 0 || rule.applications.includes('any');
    const serviceIsAny = !rule.serviceRaw || rule.serviceRaw.includes('any');
    if (serviceIsAny && appIsAny) services = ANY_SERVICE;
    else if (!appIsAny) {
      for (const app of rule.applications) {
        if (APP_PORTS[app]) services = services.concat(APP_PORTS[app]);
      }
      if (services.length === 0 && serviceIsAny) services = ANY_SERVICE;
    }
  }
  rule.services = services;
  delete rule.serviceRaw;
  return rule;
}

/** Parse a Cisco address operand starting at position i; returns [address, nextIndex]. */
function ciscoAddress(t, i) {
  const tok = t[i];
  if (tok === undefined) return ['any', i];
  if (tok === 'any' || tok === 'any4' || tok === 'any6') return ['any', i + 1];
  if (tok === 'host') return [normaliseAddress(t[i + 1]), i + 2];
  if (tok === 'object' || tok === 'object-group') return [`${tok}:${t[i + 1]}`, i + 2];
  if (/^\d+\.\d+\.\d+\.\d+$/.test(tok) && /^\d+\.\d+\.\d+\.\d+$/.test(t[i + 1] || '')) {
    const mask = t[i + 1];
    const isWildcard = mask.startsWith('0.');
    const prefix = maskToPrefix(mask, isWildcard);
    return [prefix === 0 ? 'any' : `${tok}/${prefix}`, i + 2];
  }
  if (tok.includes('/')) return [normaliseAddress(tok), i + 1];
  return [normaliseAddress(tok), i + 1];
}

function ciscoPort(t, i, protocol) {
  const op = t[i];
  const toNum = (v) => Number(v) || CISCO_PORT_NAMES[String(v).toLowerCase()] || null;
  if (op === 'eq') return [[{ protocol, from: toNum(t[i + 1]), to: toNum(t[i + 1]) }], i + 2];
  if (op === 'range') return [[{ protocol, from: toNum(t[i + 1]), to: toNum(t[i + 2]) }], i + 3];
  if (op === 'gt') return [[{ protocol, from: toNum(t[i + 1]) + 1, to: 65535 }], i + 2];
  if (op === 'lt') return [[{ protocol, from: 0, to: toNum(t[i + 1]) - 1 }], i + 2];
  if (op === 'neq') return [[{ protocol, from: 0, to: 65535 }], i + 2];
  return [null, i];
}

function parseCisco(line, index) {
  const t = tokenize(line);
  const rule = baseRule(index, 'cisco', line);
  let i = 0;
  if (t[0] === 'access-list') {
    rule.name = t[1];
    i = 2;
  } else if (/^\d+$/.test(t[0])) {
    // IOS sequence number inside an "ip access-list" block
    rule.name = `seq-${t[0]}`;
    i = 1;
  } else {
    rule.name = 'acl-entry';
  }
  if (t[i] === 'line') i += 2;
  if (t[i] === 'extended' || t[i] === 'standard') i += 1;
  const act = t[i];
  if (act !== 'permit' && act !== 'deny') return null;
  rule.action = act === 'permit' ? 'allow' : 'deny';
  i += 1;
  let protocol = (t[i] || 'ip').toLowerCase();
  if (protocol === 'object-group' || protocol === 'object') { protocol = 'any'; i += 2; } else { i += 1; }
  const [src, i2] = ciscoAddress(t, i);
  rule.sources = [src];
  i = i2;
  // optional source port
  const [, i3] = ciscoPort(t, i, protocol);
  i = i3;
  const [dst, i4] = ciscoAddress(t, i);
  rule.destinations = [dst];
  i = i4;
  const [dstPorts, i5] = ciscoPort(t, i, protocol);
  i = i5;
  if (dstPorts) rule.services = dstPorts;
  else if (protocol === 'ip') rule.services = ANY_SERVICE;
  else rule.services = [{ protocol, from: 0, to: 65535 }];
  rule.logging = t.slice(i).includes('log');
  // Cisco ACLs are interface-bound; infer direction from common ACL naming
  if (/outside|internet|untrust|wan/i.test(rule.name)) rule.fromZone = 'untrust';
  return rule;
}

function parseCanonical(line, index) {
  const body = line.replace(/^\s*RULE:\s*/i, '');
  const rule = baseRule(index, 'changeshield', line);
  const kv = {};
  for (const m of body.matchAll(/(\w+)=("[^"]*"|\S+)/g)) kv[m[1].toLowerCase()] = m[2].replace(/"/g, '');
  rule.name = kv.name || `rule-${index + 1}`;
  rule.action = /deny|drop|block/i.test(kv.action || '') ? 'deny' : 'allow';
  rule.fromZone = kv.from || kv.fromzone || null;
  rule.toZone = kv.to || kv.tozone || null;
  if (kv.zone && kv.zone.includes('->')) [rule.fromZone, rule.toZone] = kv.zone.split('->');
  rule.sources = (kv.src || 'any').split(',').map(normaliseAddress);
  rule.destinations = (kv.dst || 'any').split(',').map(normaliseAddress);
  rule.services = (kv.port || kv.service || 'any').split(',').flatMap(parsePortSpec);
  rule.logging = kv.log ? /yes|true|on/i.test(kv.log) : null;
  rule.expiry = kv.expiry || kv.expires || null;
  return rule;
}

function baseRule(index, vendor, raw) {
  return {
    id: `R${index + 1}`,
    name: null,
    vendor,
    raw: raw.trim(),
    action: 'allow',
    fromZone: null,
    toZone: null,
    sources: ['any'],
    destinations: ['any'],
    services: ANY_SERVICE,
    applications: [],
    logging: null,
    expiry: null,
    unresolved: [],
  };
}

/** Detect which lines in free text are rules, and parse them. */
function parseRules(text) {
  const lines = String(text || '').split(/\r?\n/);
  const rules = [];
  const skipped = [];
  for (const rawLine of lines) {
    const line = rawLine.replace(/^[\s>*\-`•]+/, '').replace(/`+$/, '').trim();
    if (!line) continue;
    let rule = null;
    if (/^set\s+(rulebase\s+)?security\s+rules\s+/i.test(line)) rule = parsePanOs(line, rules.length);
    else if (/^access-list\s+\S+\s+.*\b(permit|deny)\b/i.test(line)
      || /^(\d+\s+)?(permit|deny)\s+(ip|tcp|udp|icmp|object-group|object)\b/i.test(line)) rule = parseCisco(line, rules.length);
    else if (/^RULE:/i.test(line)) rule = parseCanonical(line, rules.length);
    if (rule) rules.push(rule);
    else if (/\b(permit|allow)\b.*\b(any|\d+\.\d+\.\d+\.\d+)/i.test(line)) skipped.push(line);
  }
  return { rules, skipped };
}

module.exports = { parseRules, tokenize, maskToPrefix, parsePortSpec };
