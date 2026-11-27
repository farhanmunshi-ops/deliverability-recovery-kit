#!/usr/bin/env node
/**
 * deliverability-recovery-kit CLI
 * Live RFC 7208 recursive SPF, RFC 7489 DMARC, MX, DKIM, BIMI & MTA-STS checker.
 * Maintained by Deliverability Recovery (https://deliverabilityrecovery.com/)
 *
 * Usage:
 *   node bin/dr-check.mjs company.com [--max-spf 10] [--require-dmarc-enforced] [--json]
 */

const COMMON_DKIM_SELECTORS = [
  'google', 'selector1', 'selector2', 'cf2024-1', 'k1', 's1', 's2', 'hs1', 'hs2', 'pm', 'dkim', 'default', 'resend',
];

const dohCache = new Map();

function stripQuotes(raw) {
  return raw.replace(/^"/, '').replace(/"$/, '').replace(/"\s+"/g, '');
}

async function queryDoH(name, type) {
  const key = `${name.toLowerCase()}|${type}`;
  if (dohCache.has(key)) return dohCache.get(key);
  const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`;
  const res = await fetch(url, { headers: { Accept: 'application/dns-json' } });
  if (!res.ok) return [];
  const json = await res.json();
  if (!json.Answer || json.Status !== 0) return [];
  const want = type === 'MX' ? 15 : 16;
  const out = json.Answer.filter((a) => a.type === want).map((a) =>
    type === 'TXT' ? stripQuotes(a.data) : a.data.replace(/^\d+\s+/, '').replace(/\.$/, '')
  );
  dohCache.set(key, out);
  return out;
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

  const [mx, rootTxt, dmarcTxt, bimiTxt, mtaStsTxt, ...dkimHits] = await Promise.all([
    queryDoH(domain, 'MX'),
    queryDoH(domain, 'TXT'),
    queryDoH(`_dmarc.${domain}`, 'TXT'),
    queryDoH(`default._bimi.${domain}`, 'TXT'),
    queryDoH(`_mta-sts.${domain}`, 'TXT'),
    ...COMMON_DKIM_SELECTORS.map(async (sel) => {
      const r = await queryDoH(`${sel}._domainkey.${domain}`, 'TXT');
      return r.some((x) => /v=dkim1|p=/i.test(x)) ? sel : null;
    }),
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

  return {
    ok: failures.length === 0,
    domain,
    mx,
    spfRecursiveLookups: spf.lookups,
    spfAll: spf.hasAll,
    spfPermError: Boolean(spf.permError),
    dmarcPolicy,
    dmarcRua,
    dkimSelectors: dkimHits.filter(Boolean),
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
    console.error('Usage: dr-check <domain> [--max-spf 10] [--require-dmarc-enforced] [--json]');
    process.exit(2);
  }
  const maxIdx = args.indexOf('--max-spf');
  const maxSpf = maxIdx >= 0 ? Number(args[maxIdx + 1]) : 10;
  const requireDmarcEnforced = args.includes('--require-dmarc-enforced');
  const asJson = args.includes('--json');

  const res = await inspectDomain(domain.toLowerCase(), { maxSpf, requireDmarcEnforced });
  if (asJson) {
    console.log(JSON.stringify(res, null, 2));
  } else {
    console.log(`Deliverability Recovery DNS Check: ${res.domain}`);
    console.log(`  SPF recursive lookups : ${res.spfRecursiveLookups}/${maxSpf} (${res.spfAll || 'no all'})`);
    console.log(`  DMARC policy          : ${res.dmarcPolicy}${res.dmarcRua ? ` (rua=${res.dmarcRua})` : ''}`);
    console.log(`  Common DKIM selectors : ${res.dkimSelectors.join(', ') || 'none matched common list'}`);
    console.log(`  BIMI / MTA-STS        : ${res.hasBimi ? 'BIMI' : 'no BIMI'} / ${res.hasMtaSts ? 'MTA-STS' : 'no MTA-STS'}`);
    console.log(`  Full browser report   : ${res.liveInspectorUrl}`);
    if (res.failures.length) {
      console.error('\nFAILURES:');
      res.failures.forEach((f) => console.error('  -', f));
    }
  }
  process.exit(res.ok ? 0 : 1);
}
