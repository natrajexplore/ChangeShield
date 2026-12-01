/** Minimal IPv4 CIDR helpers. Named objects and IPv6 are treated as "unknown". */

function ipToInt(ip) {
  const p = ip.split('.').map(Number);
  if (p.length !== 4 || p.some((o) => Number.isNaN(o) || o < 0 || o > 255)) return null;
  return ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3];
}

/** Returns { start, end, prefix } or null for 'any' (handled separately) / non-IPv4 values. */
function parseCidr(value) {
  if (value === 'any') return { start: 0, end: 0xffffffff, prefix: 0 };
  const m = String(value).match(/^(\d+\.\d+\.\d+\.\d+)(?:\/(\d{1,2}))?$/);
  if (!m) return null;
  const base = ipToInt(m[1]);
  if (base === null) return null;
  const prefix = m[2] === undefined ? 32 : Number(m[2]);
  if (prefix < 0 || prefix > 32) return null;
  const size = 2 ** (32 - prefix);
  const start = Math.floor(base / size) * size;
  return { start, end: start + size - 1, prefix };
}

/** True when every address in b is inside a. Unknown values return false. */
function contains(a, b) {
  const A = parseCidr(a);
  const B = parseCidr(b);
  if (!A || !B) return a === b;
  return A.start <= B.start && A.end >= B.end;
}

function overlaps(a, b) {
  const A = parseCidr(a);
  const B = parseCidr(b);
  if (!A || !B) return a === b;
  return A.start <= B.end && B.start <= A.end;
}

function prefixOf(value) {
  const c = parseCidr(value);
  return c ? c.prefix : null;
}

const isIpLiteral = (v) => /^\d+\.\d+\.\d+\.\d+(\/\d{1,2})?$/.test(String(v));

module.exports = { ipToInt, parseCidr, contains, overlaps, prefixOf, isIpLiteral };
