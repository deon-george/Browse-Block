// Module 3 — accept only bounded content-script findings and queue private reports.
import {enqueue, event, recordUsage} from '../../reporting.js';
import {notifyThreat} from '../../alerts.js';

const outcomes = new Set(['Detected','Action changed','Submitted without warning','Warning shown','Warning unavailable',
  'Warning dismissed','Left page','Submitted anyway','Destination changed','Resubmission failed']);
const verdicts = new Set(['High Threat','Suspicious']);
const relationships = new Set(['Same site','Cross site','Unknown']);
const brands = new Set(['Google','Microsoft','GitHub','PayPal']);
const booleanFields = ['brandMismatch','knownPhishing','password','otpField','username','loginButton',
  'modal','popup','actionChanged','insecure','badTarget','getPassword'];
const fields = new Set(['pageHost','destinationHost','relationship','brand','method',...booleanFields]);
// Module 3 — load only the exact-match shard needed for a hostname.
const knownShards = new Map();
function shard(host) {
  let value = 0x811c9dc5;
  for (let i=0; i<host.length; i++) value = Math.imul(value ^ host.charCodeAt(i), 0x01000193) >>> 0;
  return (value & 63).toString(16).padStart(2,'0');
}
export async function knownHost(host) {
  if (!host) return false;
  const index = shard(host);
  if (!knownShards.has(index)) {
    const loading = fetch(chrome.runtime.getURL('modules/credentials/known_hosts/' + index + '.txt.gz'))
      .then(async response => {
        if (!response.ok || !response.body) throw new Error('Phishing host shard unavailable');
        const text = await new Response(response.body.pipeThrough(new DecompressionStream('gzip'))).text();
        return new Set(text.trimEnd().split('\n'));
      }).catch(error => {knownShards.delete(index);throw error;});
    knownShards.set(index, loading);
  }
  return (await knownShards.get(index)).has(host);
}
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
    if (!['CREDENTIAL_FINDING','CREDENTIAL_REPUTATION'].includes(msg?.type) ||
        sender.id !== chrome.runtime.id || !sender.tab ||
        !/^https?:\/\//.test(sender.url)) return;
    const origin = new URL(sender.url).hostname.toLowerCase();
    if (msg.type === 'CREDENTIAL_REPUTATION') {
      const names = Object.keys(msg);
      if (names.length !== 3 || !names.every(key => ['type','pageHost','destinationHost'].includes(key)) ||
          msg.pageHost !== origin || !hostname(msg.pageHost) ||
          msg.destinationHost !== '' && !hostname(msg.destinationHost)) {
        respond({ready:false}); return;
      }
      Promise.all([knownHost(msg.pageHost),knownHost(msg.destinationHost)])
        .then(matches=>respond({ready:true,known:matches.some(Boolean)}),()=>respond({ready:false}));
      return true;
    }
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
      .then(() => notifyThreat(sender.tab.id, 3, msg.verdict, msg.outcome))
      .then(() => respond({stored:true}), () => respond({stored:false}));
    return true;
  });
}
