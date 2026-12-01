import { el } from './ui.js';
import { setupLive } from './live.js';
import { setupReports } from './reports.js';

const reports = setupReports();
function navigate() {
  const reportsOpen = location.hash === '#reports';
  el('liveView').hidden = reportsOpen;
  el('reportsView').hidden = !reportsOpen;
  el(reportsOpen ? 'reportsLink' : 'liveLink').setAttribute('aria-current', 'page');
  el(reportsOpen ? 'liveLink' : 'reportsLink').removeAttribute('aria-current');
  if (reportsOpen) reports.load();
}
window.addEventListener('hashchange', navigate);
navigate();
setupLive(reports.saved);
