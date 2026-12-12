// Browser activity — count completed Resource Timing entries for this document.
(() => {
  if (globalThis.bbResourceCounterStarted || chrome.extension.inIncognitoContext ||
      !globalThis.PerformanceObserver?.supportedEntryTypes.includes('resource')) return;
  globalThis.bbResourceCounterStarted = true;

  let count = 0;
  const observer = new PerformanceObserver(entries => {
    count += entries.getEntries().length;
  });
  observer.observe({ type: 'resource', buffered: true });

  chrome.runtime.onMessage.addListener((message, sender, reply) => {
    if (message.type !== 'BB_RESOURCE_COUNT' || sender.id !== chrome.runtime.id || sender.tab) return;
    count += observer.takeRecords().length;
    reply(count);
  });
})();
