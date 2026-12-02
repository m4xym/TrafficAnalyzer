import { api, date, el, json } from './ui.js';

export function showEndpointLabels(report, endpointCells) {
  const analysis = report.analysis;
  const addresses = new Set(endpointCells.map(([, ip]) => ip));

  // A detached result cannot overwrite a newer report after a slow lookup.
  const providers = document.createElement('div');
  el('providerLabels').replaceChildren(providers);
  providers.textContent = 'Checking provider ranges…';
  api('providers', json('POST', [...addresses])).then(result => {
    const matches = Object.entries(result.labels);
    providers.textContent = 'AWS range snapshot published ' + date(result.publishedUtc) +
      (matches.length ? '.' : '. No matching endpoints.');
    for (const [cell, ip] of endpointCells) {
      const label = result.labels[ip];
      if (label) {
        const hint = document.createElement('small');
        hint.textContent = 'Provider: ' + label;
        cell.append(document.createElement('br'), hint);
      }
    }
  }).catch(() => { providers.textContent = 'Provider lookup unavailable.'; });

  const rows = el('dnsLabels');
  rows.replaceChildren();
  el('dnsTable').hidden = !analysis.observedDns?.length;
  el('dnsNote').textContent = analysis.observedDns == null
    ? 'Reimport the original capture to obtain DNS observations.'
    : analysis.observedDns.length
      ? 'Answers observed for this client before matching traffic within the answer TTL.'
      : 'No matching DNS answers observed for these conversations.';
  for (const item of analysis.observedDns || []) {
    const row = rows.insertRow();
    for (const value of [item.client, item.address, item.name, date(item.answerUtc),
      item.ttlSeconds + ' s', date(item.matchedUtc)]) row.insertCell().textContent = value;
  }
}
