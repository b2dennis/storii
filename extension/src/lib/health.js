// Password health, as internal/vault/health.go (shared cases: testdata/health.json).
export const WEAK_BITS = 50;
export const PWNED_RANGE_URL = 'https://api.pwnedpasswords.com/range/';

// testdata/common-passwords.txt; the tests check this copy matches.
export const COMMON = new Set(`
abc abcd abcde abcdef abcdefg abcdefgh access admin administrator andrew apple april asdf asdfgh asdfghjkl
ashley august autumn azerty bailey banana baseball basel basketball batman bern bienvenue bitwarden buster
butterfly changeme charlie cheese chocolate ciao computer contrasena cookie daniel december default dezember
dragon engel facebook februar february ferrari flower football freedom fruehling fuckoff fuckyou fussball
geneve genf ginger golf google guest hallo harley hase hello herbst hockey hola hunter ichliebedich iloveu
iloveyou instagram internet januar january jennifer jessica jetaime jordan joshua juli july june juni killer
lastpass letmein liebe linux login love lovely loveyou luzern maerz maggie march master matrix maus michael
microsoft money monkey motdepasse mustang ninja nothing november october oktober onepassword orange pass
passw passwd password passwort pepper pikachu pokemon porsche princess qazwsx qwe qwer qwerty qwertyu
qwertyuiop qwertz qwertzu qwertzuiop rainbow robert root samsung schatz schatzi schweiz secret secure
security september shadow soccer sommer spiderman spring starwars storii suisse summer sunshine superman
svizzera switzerland tennis test tester testing thomas tigger trustno user welcome whatever willkommen
windows winter yxcvbnm zuerich zurich zxcvbnm`.trim().split(/\s+/));

const LEET = { '@': 'a', 4: 'a', 3: 'e', 1: 'i', '!': 'i', 0: 'o', $: 's', 5: 's', 7: 't' };

// A well-known password with small changes: lowercased (ASCII only), with the digits and symbols at both ends cut off
// and leetspeak undone in what's left, it's on the list. "P@ssw0rd2024!" is common.
export function isCommon(pw) {
  const core = pw.replace(/[A-Z]/g, (c) => c.toLowerCase()).replace(/^[^a-z]+|[^a-z]+$/g, '');
  return COMMON.has([...core].map((c) => LEET[c] ?? c).join(''));
}

// The rule for master and backup passwords: under 12 characters, fewer than three of lowercase, uppercase, digits and
// anything else, or isCommon. Shared cases: testdata/health.json "master".
export function weakMaster(pw) {
  const kinds = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^a-zA-Z0-9]/].filter((r) => r.test(pw)).length;
  return [...pw].length < 12 || kinds < 3 || isCommon(pw);
}

export const WEAK_MASTER_HINT =
  'Use at least 12 characters with three of: lowercase, uppercase, digits, symbols, and nothing well-known like Passw0rd2024.';

// Too short or too guessable: under 8 characters, under 5 different ones, isCommon, or under WEAK_BITS by
// length × log2(pool), where the pool counts 26 lowercase, 26 uppercase, 10 digits and 33 for anything else.
export function isWeak(pw) {
  const r = [...pw];
  if (r.length < 8) return true;
  if (new Set(r).size < 5 || isCommon(pw)) return true;
  let lower = false, upper = false, digit = false, other = false;
  for (const c of r) {
    if (c >= 'a' && c <= 'z') lower = true;
    else if (c >= 'A' && c <= 'Z') upper = true;
    else if (c >= '0' && c <= '9') digit = true;
    else other = true;
  }
  const pool = (lower ? 26 : 0) + (upper ? 26 : 0) + (digit ? 10 : 0) + (other ? 33 : 0);
  return r.length * Math.log2(pool) < WEAK_BITS;
}

const passwordItems = (items) => Object.entries(items)
  .filter(([, it]) => it.kind === 'secret' && it.type === 'password' && it.fields?.password);

// items: id → item. Weak ids, and groups of ids sharing a password (sorted, groups by their first id).
export function checkHealth(items) {
  const weak = [];
  const by = new Map();
  for (const [id, it] of passwordItems(items)) {
    const pw = it.fields.password;
    if (isWeak(pw)) weak.push(id);
    by.set(pw, [...(by.get(pw) || []), id]);
  }
  const cmp = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
  const reused = [...by.values()].filter((g) => g.length > 1).map((g) => g.sort(cmp)).sort((a, b) => cmp(a[0], b[0]));
  return { weak: weak.sort(cmp), reused };
}

// The uppercase SHA-1 split into the 5 characters sent to Have I Been Pwned and the rest, looked up in its answer.
export async function pwnedHash(pw) {
  const d = new Uint8Array(await crypto.subtle.digest('SHA-1', new TextEncoder().encode(pw)));
  const h = [...d].map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
  return [h.slice(0, 5), h.slice(5)];
}

// How often suffix appears in a range answer ("SUFFIX:COUNT" lines; padding lines have count 0).
export function pwnedCount(body, suffix) {
  for (const line of body.split('\n')) {
    const [s, n] = line.trim().split(':');
    if (n !== undefined && s.toUpperCase() === suffix.toUpperCase()) return parseInt(n, 10) || 0;
  }
  return 0;
}

// Asks Have I Been Pwned; only the first 5 hex digits of the SHA-1 leave the device, and the answer is padded.
export async function pwned(pw, fetchFn = fetch) {
  const [prefix, suffix] = await pwnedHash(pw);
  const res = await fetchFn(PWNED_RANGE_URL + prefix, { headers: { 'Add-Padding': 'true' } });
  if (!res.ok) throw new Error(`Breach check failed (${res.status})`);
  return pwnedCount(await res.text(), suffix);
}
