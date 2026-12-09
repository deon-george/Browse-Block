// Module 2 — record trusted browser outcomes and bounded content-script evidence.
import { enqueue, event, recordUsage } from '../../reporting.js';
import { notifyThreat } from '../../alerts.js';

const sources = new Set(['location.hash', 'location.search', 'location.href', 'decoded literal']);
const sinks = new Set(['innerHTML', 'outerHTML', 'write', 'writeln', 'eval']);

async function record(host, reason, action, outcome, evidence, verdict = 'High Threat', tabId) {
  await enqueue(event(2, host, verdict, reason, action, outcome, evidence));
  await recordUsage(2, outcome);
  await notifyThreat(tabId, 2, verdict, outcome);
}

export function registerXss() {
  chrome.runtime.onMessage.addListener((msg, sender, respond) => {
    if (msg.type !== 'XSS_FINDING' || sender.id !== chrome.runtime.id || !sender.tab ||
        !/^https?:\/\//.test(sender.url)) return;
    const external = msg.source === 'insecure external URL' && msg.sink === 'script.src';
    if (!external && (!sources.has(msg.source) || !sinks.has(msg.sink))) return;
    const shown = !external && msg.shown === true;
    record(new URL(sender.url).hostname, external ? 'HTTPS page references an insecure external script' : 'Suspicious inline script data flow',
      external ? 'Observe' : 'Warn', shown ? 'Warning shown' : 'Detected', {source: msg.source, sink: msg.sink},
      external ? 'Suspicious' : 'High Threat', sender.tab.id)
      .then(() => respond({stored:true}), () => respond({stored:false}));
    return true;
  });
  // Chrome supplies rule-match feedback for the supported unpacked installation.
  chrome.declarativeNetRequest?.onRuleMatchedDebug?.addListener(({rule, request}) => {
    if (rule.rulesetId !== 'xss_resources' || request.type !== 'script') return;
    const origin = /^https?:\/\//.test(request.initiator) ? request.initiator : request.url;
    void record(new URL(origin).hostname, 'Script matched the bundled resource blocklist',
      'Block script request', 'Blocked', {ruleId: rule.ruleId, resourceHost: new URL(request.url).hostname},
      'High Threat', request.tabId);
  });
}
