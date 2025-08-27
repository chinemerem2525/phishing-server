// Tiny helpers for feature extraction (no external libs to keep it simple)
const URL_REGEX = /\bhttps?:\/\/[^\s)>'"]+/gi;
const EMAIL_REGEX = /[\w.+-]+@([A-Za-z0-9-]+\.)+[A-Za-z]{2,}/g;

// return array of urls
export function extractUrls(text) {
  return (text.match(URL_REGEX) || []).map(u => u.trim());
}

// return array of email-like strings
export function extractEmails(text) {
  return (text.match(EMAIL_REGEX) || []).map(e => e.trim());
}

export function domainOfEmail(email) {
  const at = email.indexOf('@');
  return at === -1 ? '' : email.slice(at + 1).toLowerCase();
}

export function getHostname(url) {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return '';
  }
}

export function isIpHostname(hostname) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname);
}

export function hasPunycode(hostname) {
  return hostname.includes('xn--'); // quick signal for IDN/punycode (possible homograph)
}

export function hasUrlShortener(hostname) {
  const shorteners = new Set([
    'bit.ly','t.co','tinyurl.com','goo.gl','ow.ly','is.gd','buff.ly','cutt.ly','rebrand.ly','shorte.st'
  ]);
  return shorteners.has(hostname);
}

export function hasSuspiciousTld(hostname) {
  const tlds = [
    '.zip','.mov','.tk','.gq','.work','.cn','.ru','.rest','.xyz','.country','.top'
  ];
  return tlds.some(tld => hostname.endsWith(tld));
}

export function headerValue(headers, key) {
  // crude parse, expecting raw header string
  const lines = (headers || '').split(/\r?\n/);
  const needle = key.toLowerCase();
  for (const line of lines) {
    const idx = line.indexOf(':');
    if (idx > 0) {
      const k = line.slice(0, idx).trim().toLowerCase();
      if (k === needle) return line.slice(idx + 1).trim();
    }
  }
  return '';
}
