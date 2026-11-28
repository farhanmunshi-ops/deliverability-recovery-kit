#!/usr/bin/env node
/**
 * deliverability-recovery-kit CLI (v1.1.0)
 * Live RFC 7208 recursive SPF, RFC 7489 DMARC, RFC 6376 DKIM RSA key-strength, MX, BIMI & MTA-STS checker.
 * Maintained by Deliverability Recovery (https://deliverabilityrecovery.com/)
 *
 * Usage:
 *   node bin/dr-check.mjs company.com [--max-spf 10] [--require-dmarc-enforced] [--dkim selector1,google] [--json]
 */

const COMMON_DKIM_SELECTORS = [
  'google', 'selector1', 'selector2', 'cf2024-1', 'k1', 's1', 's2', 'hs1', 'hs2', 'pm', 'dkim', 'default', 'resend',
];

const dohCache = new Map();

function stripQuotes(raw) {
  return raw.replace(/^"/, '').replace(/"$/, '').replace(/"\s+"/g, '');
}

async function queryDoHFull(name, type) {
  const key = `full|${name.toLowerCase()}|${type}`;
  if (dohCache.has(key)) return dohCache.get(key);
  const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`;
  const res = await fetch(url, { headers: { Accept: 'application/dns-json' } });
  if (!res.ok) return { cname: null, values: [] };
  const json = await res.json();
  if (!json.Answer || json.Status !== 0) return { cname: null, values: [] };
  const want = type === 'MX' ? 15 : 16;
  let cname = null;
  const values = [];
  for (const a of json.Answer) {
    if (a.type === 5 && !cname) cname = a.data.replace(/\.$/, '');
    if (a.type === want) {
      values.push(type === 'TXT' ? stripQuotes(a.data) : a.data.replace(/^\d+\s+/, '').replace(/\.$/, ''));
    }
  }
  const out = { cname, values };
  dohCache.set(key, out);
  return out;
}

async function queryDoH(name, type) {
  return (await queryDoHFull(name, type)).values;
}

function readDerLen(buf, offset) {
  if (offset >= buf.length) return null;
  const b = buf[offset];
  if ((b & 0x80) === 0) return { len: b, next: offset + 1 };
  const n = b & 0x7f;
  if (n === 0 || n > 4 || offset + 1 + n > buf.length) return null;
  let len = 0;
  for (let i = 0; i < n; i++) len = (len << 8) | buf[offset + 1 + i];
  return { len, next: offset + 1 + n };
}

function decodeRsaBits(pBase64) {
  const clean = String(pBase64 || '').replace(/\s+/g, '');
  if (!clean) return 0;
  let buf;
  try {
    buf = Buffer.from(clean, 'base64');
  } catch {
    return null;
  }
  if (buf[0] !== 0x30) return null;
  const outer = readDerLen(buf, 1);
  if (!outer) return null;
  let pos = outer.next;
  if (buf[pos] === 0x30) {
    const alg = readDerLen(buf, pos + 1);
    if (!alg) return null;
    pos = alg.next + alg.len;
    if (buf[pos] === 0x03) {
      const bitStr = readDerLen(buf, pos + 1);
      if (!bitStr) return null;
      pos = bitStr.next + 1;
      if (buf[pos] === 0x30) {
        const inner = readDerLen(buf, pos + 1);
        if (!inner) return null;
        pos = inner.next;
      }
    }
  }
  if (buf[pos] === 0x02) {
    const mod = readDerLen(buf, pos + 1);
    if (!mod) return null;
    let s = mod.next;
    let cnt = mod.len;
    while (cnt > 1 && buf[s] === 0x00) { s++; cnt--; }
    const bits = cnt * 8 - (buf[s] ? Math.clz32(buf[s]) - 24 : 8);
    for (const std of [512, 1024, 2048, 3072, 4096]) {
      if (Math.abs(bits - std) <= 8) return std;
    }
    return bits;
  }
  return null;
}

async function checkDkimSelector(domain, selector) {
  const host = `${selector}._domainkey.${domain}`;
  const { cname, values } = await queryDoHFull(host, 'TXT');
  const txt = values.find((x) => /v=dkim1|p=/i.test(x));
  if (!txt) return { selector, host, found: false, cnameTarget: cname };
  const pMatch = txt.match(/(?:^|;\s*)p\s*=\s*([^;]*)/i);
  const kMatch = txt.match(/(?:^|;\s*)k\s*=\s*([^;]+)/i);
  const keyType = (kMatch ? kMatch[1].trim().toLowerCase() : 'rsa');
  const pVal = pMatch ? pMatch[1].trim() : '';
  const bits = keyType === 'ed25519' ? 256 : pVal === '' ? 0 : decodeRsaBits(pVal);
  return { selector, host, found: true, cnameTarget: cname, keyType, bits };
}

async function countRecursiveSpf(domain, depth = 0, seen = new Set()) {
  if (depth > 8 || seen.has(domain.toLowerCase())) return { lookups: 0, hasAll: null, permError: false };
  seen.add(domain.toLowerCase());
  const txts = await queryDoH(domain, 'TXT');
  const spfs = txts.filter((t) => /^v=spf1(\s|$)/i.test(t.trim()));
  if (spfs.length === 0) return { lookups: 0, hasAll: null, permError: false, missing: true };
  if (spfs.length > 1) return { lookups: 0, hasAll: null, permError: true, multiple: true };

  let lookups = 0;
  let hasAll = null;
  for (const tok of spfs[0].trim().split(/\s+/)) {
    const lower = tok.toLowerCase();
    if (/^[+\-~?]?all$/i.test(lower)) hasAll = lower;
    if (lower.startsWith('include:')) {
      lookups += 1;
      const sub = await countRecursiveSpf(tok.slice(8).replace(/^[+\-~?]/, ''), depth + 1, seen);
      lookups += sub.lookups;
    } else if (lower.startsWith('redirect=')) {
      lookups += 1;
      const sub = await countRecursiveSpf(tok.slice(9), depth + 1, seen);
      lookups += sub.lookups;
      if (!hasAll && sub.hasAll) hasAll = sub.hasAll;
    } else if (
      lower === 'a' || lower.startsWith('a:') || lower.startsWith('a/') ||
      lower === 'mx' || lower.startsWith('mx:') || lower.startsWith('mx/') ||
      lower.startsWith('ptr') || lower.startsWith('exists:')
    ) {
      lookups += 1;
    }
  }
  return { lookups, hasAll, permError: lookups > 10, record: spfs[0] };
}

export async function inspectDomain(domain, opts = {}) {
  const maxSpf = Number(opts.maxSpf ?? 10);
  const requireEnforced = Boolean(opts.requireDmarcEnforced);
  const customDkim = Array.isArray(opts.dkimSelectors) ? opts.dkimSelectors : [];

  const [mx, rootTxt, dmarcTxt, bimiTxt, mtaStsTxt, ...dkimChecks] = await Promise.all([
    queryDoH(domain, 'MX'),
    queryDoH(domain, 'TXT'),
    queryDoH(`_dmarc.${domain}`, 'TXT'),
    queryDoH(`default._bimi.${domain}`, 'TXT'),
    queryDoH(`_mta-sts.${domain}`, 'TXT'),
    ...(customDkim.length ? customDkim : COMMON_DKIM_SELECTORS).map((sel) => checkDkimSelector(domain, sel)),
  ]);

  const spfRecords = rootTxt.filter((t) => /^v=spf1(\s|$)/i.test(t.trim()));
  const spf = spfRecords.length === 1
    ? await countRecursiveSpf(domain)
    : { lookups: 0, hasAll: null, permError: spfRecords.length > 1, missing: spfRecords.length === 0, multiple: spfRecords.length > 1 };

  const dmarcRecords = dmarcTxt.filter((t) => /^v=dmarc1\s*;/i.test(t.trim()));
  let dmarcPolicy = 'missing';
  let dmarcRua = null;
  if (dmarcRecords.length > 1) dmarcPolicy = 'duplicate_error';
  else if (dmarcRecords.length === 1) {
    const pm = dmarcRecords[0].match(/(?:^|;\s*)p\s*=\s*([a-z]+)/i);
    const rm = dmarcRecords[0].match(/(?:^|;\s*)rua\s*=\s*([^;]+)/i);
    dmarcPolicy = pm ? pm[1].toLowerCase() : 'invalid';
    dmarcRua = rm ? rm[1].trim() : null;
  }

  const dkimFound = dkimChecks.filter((d) => d.found);
  const failures = [];
  if (spfRecords.length === 0) failures.push('Missing v=spf1 record');
  if (spfRecords.length > 1) failures.push(`Multiple v=spf1 records (${spfRecords.length}) -> RFC 7208 PermError`);
  if (spf.lookups > maxSpf) failures.push(`Recursive SPF lookups (${spf.lookups}) exceed limit (${maxSpf})`);
  if (dmarcPolicy === 'missing' || dmarcPolicy === 'duplicate_error' || dmarcPolicy === 'invalid') {
    failures.push(`Invalid or missing DMARC policy (${dmarcPolicy})`);
  }
  if (requireEnforced && !['quarantine', 'reject'].includes(dmarcPolicy)) {
    failures.push(`DMARC policy is ${dmarcPolicy}, expected quarantine or reject`);
  }
  if (customDkim.length) {
    for (const d of dkimChecks) {
      if (!d.found) failures.push(`Custom DKIM selector missing: ${d.host}`);
      else if (d.keyType === 'rsa' && d.bits !== null && d.bits < 1024) {
        failures.push(`Insecure RSA DKIM key (${d.bits}-bit) on ${d.host}`);
      }
    }
  }

  return {
    ok: failures.length === 0,
    domain,
    mx,
    spfRecursiveLookups: spf.lookups,
    spfAll: spf.hasAll,
    spfPermError: Boolean(spf.permError),
    dmarcPolicy,
    dmarcRua,
    dkimSelectors: dkimFound.map((d) => d.selector),
    dkimDetails: dkimFound,
    hasBimi: bimiTxt.some((t) => /^v=bimi1/i.test(t.trim())),
    hasMtaSts: mtaStsTxt.some((t) => /^v=stsv1/i.test(t.trim())),
    failures,
    liveInspectorUrl: `https://deliverabilityrecovery.com/inspector/?domain=${domain}`,
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const args = process.argv.slice(2);
  const domain = args.find((a) => !a.startsWith('--'));
  if (!domain) {
    console.error('Usage: dr-check <domain> [--max-spf 10] [--require-dmarc-enforced] [--dkim sel1,sel2] [--json]');
    process.exit(2);
  }
  const maxIdx = args.indexOf('--max-spf');
  const maxSpf = maxIdx >= 0 ? Number(args[maxIdx + 1]) : 10;
  const dkimIdx = args.indexOf('--dkim');
  const dkimSelectors = dkimIdx >= 0 && args[dkimIdx + 1] ? args[dkimIdx + 1].split(',').map((s) => s.trim()).filter(Boolean) : [];
  const requireDmarcEnforced = args.includes('--require-dmarc-enforced');
  const asJson = args.includes('--json');

  const res = await inspectDomain(domain.toLowerCase(), { maxSpf, requireDmarcEnforced, dkimSelectors });
  if (asJson) {
    console.log(JSON.stringify(res, null, 2));
  } else {
    console.log(`Deliverability Recovery DNS Check: ${res.domain}`);
    console.log(`  SPF recursive lookups : ${res.spfRecursiveLookups}/${maxSpf} (${res.spfAll || 'no all'})`);
    console.log(`  DMARC policy          : ${res.dmarcPolicy}${res.dmarcRua ? ` (rua=${res.dmarcRua})` : ''}`);
    console.log(
      `  DKIM keys found       : ${
        res.dkimDetails.length
          ? res.dkimDetails.map((d) => `${d.selector} (${d.keyType.toUpperCase()} ${d.bits ?? '?'}-bit)`).join(', ')
          : 'none matched'
      }`
    );
    console.log(`  BIMI / MTA-STS        : ${res.hasBimi ? 'BIMI' : 'no BIMI'} / ${res.hasMtaSts ? 'MTA-STS' : 'no MTA-STS'}`);
    console.log(`  Full browser report   : ${res.liveInspectorUrl}`);
    if (res.failures.length) {
      console.error('\nFAILURES:');
      res.failures.forEach((f) => console.error('  -', f));
    }
  }
  process.exit(res.ok ? 0 : 1);
}
