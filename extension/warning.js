// Module 1 — phishing warning and user actions.
const id = location.hash.slice(1);
const visit = document.getElementById('visitAnyway');
async function show() {
  const state = await chrome.runtime.sendMessage({ type: 'WARNING', id });
  if (state.error) {
    document.querySelector('.fine').textContent = state.error;
    visit.hidden = true;
    return;
  }
  document.getElementById('displayUrl').textContent = state.url;
  const score = (state.probability * 100).toFixed(1) + '%';
  document.getElementById('displayConfidence').textContent = score;
  document.getElementById('confBar').style.setProperty('--conf-w', score);
  visit.onclick = () => chrome.runtime.sendMessage({ type: 'WARNING', id, visit: true });
}
document.getElementById('goBack').onclick = async () => {
  const tab = await chrome.tabs.getCurrent();
  await chrome.tabs.update(tab.id, { url: 'https://www.google.com/' });
};
show().catch(e => { document.querySelector('.fine').textContent = e.message; });
