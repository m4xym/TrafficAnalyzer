import { el } from './ui.js';
import { setupLive } from './live.js';
import { setupReports } from './reports.js';
import { setupDissector } from './dissector.js';

const reports = setupReports();
const views = ['live', 'reports', 'dissector'];
function navigate() {
  const hash = location.hash.slice(1);
  const current = views.includes(hash) ? hash : 'live';
  for (const view of views) {
    const active = view === current;
    el(view + 'View').hidden = !active;
    const link = el(view + 'Link');
    if (active) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  }
  if (current === 'reports') reports.load();
  else reports.closeInspectors();
}
window.addEventListener('hashchange', navigate);
setupDissector();
navigate();
setupLive(reports.saved);
