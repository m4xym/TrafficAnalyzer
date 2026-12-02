import { api, date, el, json } from './ui.js';

function addHostnameActions(endpointCells) {
  const groups = new Map();
  for (const [cell, ip] of endpointCells) {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'resolveHost';
    button.textContent = 'Resolve hostname';
    button.setAttribute('aria-label', 'Resolve hostname for ' + ip);
    const output = document.createElement('small');
    output.setAttribute('role', 'status');
    cell.append(document.createElement('br'), button, output);
    if (!groups.has(ip)) groups.set(ip, []);
    const peers = groups.get(ip);
    peers.push({button, output});
    button.onclick = async () => {
      for (const peer of peers) {
        peer.button.disabled = true;
        peer.output.textContent = 'Looking up…';
      }
      try {
        const result = await api('hostnames?address=' + encodeURIComponent(ip));
        const label = result.hostname ? 'Resolved hostname: ' + result.hostname : 'No hostname found';
        for (const peer of peers) {
          peer.output.textContent = label + ' · ' + date(result.lookedUpUtc);
          peer.button.textContent = 'Resolve again';
        }
      } catch (error) {
        for (const peer of peers) peer.output.textContent = error.message;
      } finally {
        for (const peer of peers) peer.button.disabled = false;
      }
    };
  }
}

export function showEndpointLabels(report, endpointCells) {
  addHostnameActions(endpointCells);
  const analysis = report.analysis;
  const addresses = new Set(endpointCells.map(([, ip]) => ip));

  // A detached result cannot overwrite a newer report after a slow lookup.
  const providers = document.createElement('div');
  el('providerLabels').replaceChildren(providers);
  providers.hidden = true;
  api('providers', json('POST', [...addresses])).then(result => {
    const matches = Object.entries(result.labels);
    providers.hidden = !matches.length;
    providers.textContent = 'AWS range snapshot published ' + date(result.publishedUtc) + '.';
    for (const [cell, ip] of endpointCells) {
      const label = result.labels[ip];
      if (label) {
        const hint = document.createElement('small');
        hint.textContent = 'Provider: ' + label;
        cell.append(document.createElement('br'), hint);
      }
    }
  }).catch(() => { providers.hidden = false; providers.textContent = 'Provider lookup unavailable.'; });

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
