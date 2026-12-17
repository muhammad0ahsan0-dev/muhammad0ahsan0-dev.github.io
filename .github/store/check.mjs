// Read-only: checks that Apple accepts the App Store Connect key, and lists the apps and their store pages.
import { sign } from 'node:crypto';
const { ASC_KEY_ID, ASC_ISSUER_ID, ASC_KEY_P8 } = process.env;
const missing = ['ASC_KEY_ID', 'ASC_ISSUER_ID', 'ASC_KEY_P8'].filter(n => !process.env[n]?.trim());
if (missing.length) { console.log('Missing secrets: ' + missing.join(', ')); process.exit(1); }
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
console.log('Key accepted. Apps: ' + apps.length);
for (const a of apps) {
  console.log('\n' + a.attributes.name + ' | ' + a.attributes.bundleId + ' | ' + a.attributes.primaryLocale);
  for (const v of await get(`apps/${a.id}/appStoreVersions?limit=5`)) {
    console.log('  version ' + v.attributes.versionString + ' ' + v.attributes.platform + ' ' + (v.attributes.appVersionState || v.attributes.appStoreState));
    for (const l of await get(`appStoreVersions/${v.id}/appStoreVersionLocalizations`)) console.log('    ' + JSON.stringify(l.attributes));
  }
}
