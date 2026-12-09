// Module 3 — accept only bounded content-script findings and queue private reports.
import {enqueue, event, recordUsage} from '../../reporting.js';

const outcomes = new Set(['Detected','Action changed','Submitted without warning','Warning shown','Warning unavailable',
  'Warning dismissed','Left page','Submitted anyway','Destination changed','Resubmission failed']);
const verdicts = new Set(['High Threat','Suspicious']);
const relationships = new Set(['Same site','Cross site','Unknown']);
const brands = new Set(['Google','Microsoft','GitHub','PayPal']);
const booleanFields = ['brandMismatch','knownPhishing','password','otpField','username','loginButton',
  'modal','popup','actionChanged','insecure','badTarget','getPassword'];
const fields = new Set(['pageHost','destinationHost','relationship','brand','method',...booleanFields]);
function hostname(value) {
  return typeof value === 'string' && value.length <= 253 &&
    /^(?:[a-z0-9-]{1,63}\.)*[a-z0-9-]{1,63}$/.test(value) &&
    value.split('.').every(label => !label.startsWith('-') && !label.endsWith('-'));
}
function valid(e, origin) {
  return e && typeof e === 'object' && !Array.isArray(e) &&
    Object.keys(e).length === fields.size && Object.keys(e).every(key => fields.has(key)) &&
    hostname(e.pageHost) && e.pageHost === origin &&
    (e.destinationHost === '' || hostname(e.destinationHost)) &&
    relationships.has(e.relationship) && (e.brand === null || brands.has(e.brand)) &&
    ['get','post','dialog'].includes(e.method) && booleanFields.every(key => typeof e[key] === 'boolean');
}
export function registerCredentials() {
  chrome.runtime.onMessage.addListener((msg, sender, respond) => {
    if (msg?.type !== 'CREDENTIAL_FINDING' || sender.id !== chrome.runtime.id || !sender.tab ||
        !/^https?:\/\//.test(sender.url)) return;
    const origin = new URL(sender.url).hostname.toLowerCase();
    if (!verdicts.has(msg.verdict) || !outcomes.has(msg.outcome) || !valid(msg.evidence, origin)) {
      respond({stored:false}); return;
    }
    const e = msg.evidence;
    const reason = e.knownPhishing ? 'Host in local phishing intelligence' :
      e.brandMismatch ? 'Displayed brand does not match the page domain' :
      e.getPassword ? 'Password form uses a GET request' :
      e.insecure || e.badTarget ? 'Credentials may go to an insecure destination' :
      e.relationship === 'Cross site' ? 'Login form sends data to another site' : 'Credential form changed';
    const action = msg.outcome === 'Action changed' ? 'Observe' :
      msg.verdict === 'High Threat' ? 'Warn before submission' : 'Observe submission';
    enqueue(event(3, origin, msg.verdict, reason, action, msg.outcome, e))
      .then(() => recordUsage(3, msg.outcome))
      .then(() => respond({stored:true}), () => respond({stored:false}));
    return true;
  });
}
