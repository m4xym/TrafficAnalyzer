import { api, date, el, json, number } from './ui.js';

function addHostnameActions(endpointCells) {
  const groups = new Map();
  for (const [cell, ip] of endpointCells) {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'resolveHost';
    button.textContent = 'Знайти ім’я вузла';
    button.setAttribute('aria-label', 'Знайти ім’я вузла для адреси ' + ip);
    const output = document.createElement('small');
    output.setAttribute('role', 'status');
    cell.append(document.createElement('br'), button, output);
    if (!groups.has(ip)) groups.set(ip, []);
    const peers = groups.get(ip);
    peers.push({button, output});
    button.onclick = async () => {
      for (const peer of peers) {
        peer.button.disabled = true;
        peer.output.textContent = 'Пошук…';
      }
      try {
        const result = await api('hostnames?address=' + encodeURIComponent(ip));
        const label = result.hostname ? 'Ім’я вузла · ' + result.hostname : 'Ім’я вузла не знайдено';
        for (const peer of peers) {
          peer.output.textContent = label + ' · ' + date(result.lookedUpUtc);
          peer.button.textContent = 'Повторити пошук';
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
    providers.textContent = 'Діапазони IP-адрес AWS опубліковано ' + date(result.publishedUtc) + '.';
    for (const [cell, ip] of endpointCells) {
      const label = result.labels[ip];
      if (label) {
        const hint = document.createElement('small');
        hint.textContent = 'Постачальник · ' + label;
        cell.append(document.createElement('br'), hint);
      }
    }
  }).catch(() => { providers.hidden = false; providers.textContent = 'Дані про постачальника недоступні.'; });

  const rows = el('dnsLabels');
  rows.replaceChildren();
  el('dnsTable').hidden = !analysis.observedDns?.length;
  el('dnsNote').textContent = analysis.observedDns == null
    ? 'Повторно імпортуйте вихідний файл захоплення, щоб переглянути дані DNS.'
    : analysis.observedDns.length
      ? 'Відповіді DNS, після яких зафіксовано відповідний трафік клієнта в межах TTL запису.'
      : 'Відповідей DNS, пов’язаних із цим трафіком, не зафіксовано.';
  for (const item of analysis.observedDns || []) {
    const row = rows.insertRow();
    for (const value of [item.client, item.address, item.name, date(item.answerUtc),
      number(item.ttlSeconds) + ' с', date(item.matchedUtc)]) row.insertCell().textContent = value;
  }
}
