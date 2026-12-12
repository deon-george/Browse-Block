document.querySelector('[data-bb-warning-exit]').addEventListener('click', () => {
  void chrome.runtime.sendMessage({type: 'BB_LEAVE_WARNING'}).catch(() => {});
});
