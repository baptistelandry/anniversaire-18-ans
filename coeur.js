// Règles de correction et chiffrement, partagés par la page et l'outil de fabrication.
(function (root) {
  const enc = new TextEncoder(), dec = new TextDecoder();
  const TOURS = 200000;
  const MOIS = ['jan', 'fev', 'mar', 'avr', 'mai', 'juin', 'juil', 'aou', 'sep', 'oct', 'nov', 'dec'];
  const plat = s => s.normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase()
    .replace(/ø/g, 'o').replace(/ł/g, 'l').replace(/đ/g, 'd').replace(/ı/g, 'i').replace(/ß/g, 'ss').replace(/œ/g, 'oe').replace(/æ/g, 'ae');

  // Orthographe tolérante : « Paoletta » vaut « Pauleta », « Susic » vaut « Sušić ».
  function son(s) {
    return s.replace(/eau|au|ao|ou/g, 'o').replace(/ph/g, 'f').replace(/h/g, '').replace(/y/g, 'i').replace(/ck|qu|q|c/g, 'k')
      .replace(/z/g, 's').replace(/w/g, 'v').replace(/(.)\1+/g, '$1');
  }
  function mots(s) {
    const w = plat(s).replace(/[^a-z0-9]+/g, ' ').trim().split(' ').filter(Boolean);
    while (w.length > 1 && /^(le|la|les|l|un|une)$/.test(w[0])) w.shift();
    return w;
  }
  // Formes possibles d'une réponse tapée (au plus deux).
  function formes(type, brut) {
    const s = plat(String(brut)).trim();
    if (type === 'n') {
      const m = s.replace(/[\s.,'’]/g, '').match(/^\D*(\d+(?:\+\d+)?)\D*$/);
      return m ? [m[1].replace(/^0+(?=\d)/, '')] : [];
    }
    if (type === 's') {
      const m = s.match(/^\D*(\d{1,2})\D+(\d{1,2})\D*$/);
      return m ? [+m[1] + '-' + +m[2]] : [];
    }
    if (type === 'd') {
      let m = s.match(/^(\d{4})-(\d{1,2})-(\d{1,2})$/);
      if (m) return [[+m[3], +m[2], m[1]].join('/')];
      m = s.match(/(\d{1,2})\s*[\/.\- ]\s*(\d{1,2})\s*[\/.\- ]\s*(\d{4})/);
      if (m) return [[+m[1], +m[2], m[3]].join('/')];
      m = s.match(/(\d{1,2})(?:er)?\s+([a-z]+)\.?\s+(\d{4})/);
      const i = m ? MOIS.findIndex(x => m[2].startsWith(x)) : -1;
      return i < 0 ? [] : [[+m[1], i + 1, m[3]].join('/')];
    }
    const w = mots(s), out = [son(w.join(''))];
    if (w.length > 1) out.push(son(w.slice(1).join('')));
    return [...new Set(out)].filter(Boolean);
  }

  const b64 = u => btoa(String.fromCharCode(...u));
  const un64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const A32 = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ';
  function b32(u) { let o = '', v = 0, n = 0; for (const x of u) { v = (v << 8) | x; n += 8; while (n >= 5) { n -= 5; o += A32[(v >> n) & 31]; } v &= 255; } return o; }
  function un32(s) { const o = []; let v = 0, n = 0; for (const c of s) { const i = A32.indexOf(c); if (i < 0) return null; v = (v << 5) | i; n += 5; if (n >= 8) { n -= 8; o.push((v >> n) & 255); } v &= 255; } return new Uint8Array(o); }

  async function derive(cle, n, forme) {
    const k = await crypto.subtle.importKey('raw', enc.encode(forme), 'PBKDF2', false, ['deriveBits']);
    const sel = enc.encode('18|' + n + '|' + b64(cle));
    return new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: sel, iterations: TOURS }, k, 112));
  }
  // Une serrure = clé suivante (10 octets) + 4 zéros, masqués par la dérivation de la réponse.
  async function fermer(cle, n, forme, suivante) {
    const d = await derive(cle, n, forme); return b64(d.map((x, i) => x ^ (i < 10 ? suivante[i] : 0)));
  }
  async function essayer(cle, n, type, brut, serrures) {
    for (const f of formes(type, brut)) {
      const d = await derive(cle, n, f);
      for (const s of serrures) {
        const r = un64(s).map((x, i) => x ^ d[i]);
        if (r[10] + r[11] + r[12] + r[13] === 0) return r.slice(0, 10);
      }
    }
    return null;
  }
  async function aes(cle, n) {
    const h = await crypto.subtle.digest('SHA-256', enc.encode('texte|' + n + '|' + b64(cle)));
    return crypto.subtle.importKey('raw', h, 'AES-GCM', false, ['encrypt', 'decrypt']);
  }
  const IV = new Uint8Array(12); // chaque clé ne chiffre qu'un seul message
  async function chiffrer(cle, n, objet) {
    const u = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: IV }, await aes(cle, n), enc.encode(JSON.stringify(objet))));
    let s = ''; for (let i = 0; i < u.length; i += 8192) s += String.fromCharCode(...u.subarray(i, i + 8192)); return btoa(s);
  }
  async function ouvrir(cle, n, texte) {
    return JSON.parse(dec.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: IV }, await aes(cle, n), un64(texte))));
  }
  async function cleDe(maitre, n) {
    const k = await crypto.subtle.importKey('raw', maitre, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    return new Uint8Array(await crypto.subtle.sign('HMAC', k, enc.encode('cle|' + n))).slice(0, 10);
  }
  const code = (n, cle) => String(n).padStart(4, '0') + '-' + b32(cle).match(/.{4}/g).join('-');
  function lireCode(s) {
    const t = s.toUpperCase().replace(/[^0-9A-Z]/g, ''); if (t.length !== 20 || !/^\d{4}/.test(t)) return null;
    const c = un32(t.slice(4)); return c ? { n: +t.slice(0, 4), cle: c } : null;
  }
  root.Coeur = { formes, essayer, fermer, chiffrer, ouvrir, cleDe, code, lireCode, b64, un64, b32, un32 };
})(typeof window === 'undefined' ? globalThis : window);
