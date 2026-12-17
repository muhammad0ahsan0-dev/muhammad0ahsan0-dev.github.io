// Output is encrypted (public logs). Read-only: checks that Apple accepts the App Store Connect key, and lists the apps and their store pages.
import { sign, randomBytes, createCipheriv, publicEncrypt } from 'node:crypto';
import { readFileSync } from 'node:fs';
const out = [];
const log = s => out.push(s);
function finish(ok) { // only OK/FAILED is readable; the details are encrypted
  const k = randomBytes(32), iv = randomBytes(12), c = createCipheriv('aes-256-gcm', k, iv);
  const body = Buffer.concat([c.update(out.join('\n'), 'utf8'), c.final()]);
  const wrapped = publicEncrypt({ key: readFileSync(new URL('./log-public.pem', import.meta.url)), oaepHash: 'sha256' }, k);
  console.log(ok ? 'OK' : 'FAILED');
  console.log('ENC:' + [wrapped, iv, c.getAuthTag(), body].map(b => b.toString('base64')).join('.'));
  process.exitCode = ok ? 0 : 1;
}
try {
const { ASC_KEY_ID, ASC_ISSUER_ID, ASC_KEY_P8 } = process.env;
const missing = ['ASC_KEY_ID', 'ASC_ISSUER_ID', 'ASC_KEY_P8'].filter(n => !process.env[n]?.trim());
if (missing.length) throw new Error('Missing secrets: ' + missing.join(', '));
const b64 = o => Buffer.from(JSON.stringify(o)).toString('base64url');
const now = Math.floor(Date.now() / 1000);
const head = b64({ alg: 'ES256', kid: ASC_KEY_ID.trim(), typ: 'JWT' }) + '.' +
  b64({ iss: ASC_ISSUER_ID.trim(), iat: now, exp: now + 600, aud: 'appstoreconnect-v1' });
const token = head + '.' + sign('sha256', Buffer.from(head), { key: ASC_KEY_P8.trim() + '\n', dsaEncoding: 'ieee-p1363' }).toString('base64url');
async function get(path) {
  const r = await fetch('https://api.appstoreconnect.apple.com/v1/' + path, { headers: { Authorization: 'Bearer ' + token } });
  const j = await r.json();
  if (!r.ok) throw new Error(r.status + ' ' + path + ' ' + (j.errors || []).map(e => e.title + ': ' + e.detail).join('; '));
  return j.data;
}
const apps = await get('apps?limit=200&fields[apps]=name,bundleId,primaryLocale');
log('Key accepted. Apps: ' + apps.length);
for (const a of apps) {
  log('\n' + a.attributes.name + ' | ' + a.attributes.bundleId + ' | ' + a.attributes.primaryLocale);
  for (const v of await get(`apps/${a.id}/appStoreVersions?limit=5`)) {
    log('  version ' + v.attributes.versionString + ' ' + v.attributes.platform + ' ' + (v.attributes.appVersionState || v.attributes.appStoreState));
    for (const l of await get(`appStoreVersions/${v.id}/appStoreVersionLocalizations`)) log('    ' + JSON.stringify(l.attributes));
  }
}
  finish(true);
} catch (e) { log(String(e.message)); finish(false); }
