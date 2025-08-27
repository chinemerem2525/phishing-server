import {
  extractUrls, extractEmails, domainOfEmail, getHostname,
  isIpHostname, hasPunycode, hasUrlShortener, hasSuspiciousTld, headerValue
} from '../../utils/extract.js';

// Lightweight, explainable scoring model (heuristics + logistic)
// You can later swap this out for a trained ML model if needed.

const URGENCY_WORDS = [
  'urgent','immediately','suspend','verify','limited time','action required',
  'reset your password','bill overdue','final notice','confirm your account'
];

const CRED_HARVEST_WORDS = [
  'password','otp','one-time password','credit card','bank','pin','ssn','account login'
];

const BAD_ATTACH_EXT = [
  '.exe','.scr','.cmd','.bat','.js','.vbs','.jar','.zip','.rar'
];

// Tunable weights for features (rough defaults)
const W = {
  bias: -2.2,                         // base bias (pushes toward "safe" unless features trigger)
  many_links: 0.9,
  ip_url: 1.3,
  short_url: 0.8,
  suspicious_tld: 0.9,
  punycode: 0.7,
  urgency: 1.0,
  cred_words: 0.9,
  replyto_mismatch: 1.1,
  from_display_mismatch: 0.7,
  bad_attach: 0.8,
  html_links_mask: 0.9,               // "click here" style without showing URL
  all_caps_subject: 0.6,
  exclamation_spam: 0.5
};

function sigmoid(z) { return 1 / (1 + Math.exp(-z)); }

export function classifyEmail({ subject, body, from, headers }) {
  const urls = extractUrls(`${subject}\n${body}`);
  const hostnames = urls.map(getHostname).filter(Boolean);

  // Features
  const f = {
    many_links: Number(urls.length >= 3),
    ip_url: Number(hostnames.some(isIpHostname)),
    short_url: Number(hostnames.some(hasUrlShortener)),
    suspicious_tld: Number(hostnames.some(hasSuspiciousTld)),
    punycode: Number(hostnames.some(hasPunycode)),
    urgency: Number(URGENCY_WORDS.some(w => body.toLowerCase().includes(w))),
    cred_words: Number(CRED_HARVEST_WORDS.some(w => (subject+' '+body).toLowerCase().includes(w))),
    bad_attach: Number(((headers||'') + ' ' + body).toLowerCase().match(/\.(exe|scr|cmd|bat|js|vbs|jar|zip|rar)\b/) ? 1 : 0),
    html_links_mask: Number(/click here|verify (?:now|account)|login here/i.test(body) && urls.length > 0),
    all_caps_subject: Number(subject === subject.toUpperCase() && subject.replace(/[^A-Z]/g,'').length >= 6),
    exclamation_spam: Number((subject.match(/!/g) || []).length >= 2)
  };

  // Header-based: Reply-To mismatch
  const replyTo = headerValue(headers, 'Reply-To') || '';
  const fromHeader = headerValue(headers, 'From') || from || '';
  const fromEmails = extractEmails(fromHeader);
  const replyEmails = extractEmails(replyTo);
  const domFrom = fromEmails.length ? domainOfEmail(fromEmails[0]) : '';
  const domReply = replyEmails.length ? domainOfEmail(replyEmails[0]) : '';
  f.replyto_mismatch = Number(domFrom && domReply && domFrom !== domReply);

  // Display name looks like legit brand but domain isn’t (very rough)
  const displayNameLooksBrand = /microsoft|paypal|apple|amazon|netflix|google|facebook|bank/i.test(fromHeader);
  const domainLooksGeneric = domFrom && !/microsoft\.com|paypal\.com|apple\.com|amazon\.(com|co\.[a-z]{2})|netflix\.com|google\.com|facebook\.com|gmail\.com|outlook\.com/i.test(domFrom);
  f.from_display_mismatch = Number(displayNameLooksBrand && domainLooksGeneric);

  // Score + probability
  let z = W.bias;
  for (const [k, v] of Object.entries(f)) z += (W[k] || 0) * v;
 // squash extreme values & calibrate mid range
let probability = sigmoid(z);
probability = Math.min(0.99, Math.max(0.01, probability));

// optional: apply power curve to sharpen
probability = Math.pow(probability, 0.9);


  // Reasons (explanations)
  const reasons = [];
  if (f.many_links) reasons.push('Contains many links (≥3).');
  if (f.ip_url) reasons.push('Links go to raw IP addresses.');
  if (f.short_url) reasons.push('Uses URL shorteners.');
  if (f.suspicious_tld) reasons.push('Suspicious/brand-spoofing TLD detected.');
  if (f.punycode) reasons.push('Internationalized (punycode) hostname present.');
  if (f.urgency) reasons.push('Urgency/pressure language detected.');
  if (f.cred_words) reasons.push('Requests sensitive credentials/payment info.');
  if (f.replyto_mismatch) reasons.push('Reply-To domain differs from From domain.');
  if (f.from_display_mismatch) reasons.push('Display name suggests a brand but the domain does not match.');
  if (f.bad_attach) reasons.push('Potentially dangerous attachment type referenced.');
  if (f.html_links_mask) reasons.push('“Click here/verify now” style link masking.');
  if (f.all_caps_subject) reasons.push('All-caps subject line.');
  if (f.exclamation_spam) reasons.push('Excessive exclamation marks.');

  return {
    ok: true,
    label: probability >= 0.6 ? 'Likely phishing' : probability >= 0.4 ? 'Suspicious' : 'Probably safe',
    probability,                    // 0..1
    features: f,
    urls,
    reasons
  };
}
