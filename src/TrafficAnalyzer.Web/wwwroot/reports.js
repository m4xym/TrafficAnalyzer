import { showEndpointLabels } from './endpoint-labels.js';
import { api, bytes, date, el, json, notice, number } from './ui.js';
import { chart } from './chart.js';

import { setupComparison } from './comparison.js';
import { setupReportPackets } from './report-packets.js';

function socketLabel(endpoint, service) {
  const address = endpoint.address.includes(':') ? '[' + endpoint.address + ']' : endpoint.address;
  return address + ':' + endpoint.port + (service ? ' · ' + service : '');
}

export function setupReports() {
  let offset = 0,
    selected = null,
    listRequest = 0,
    detailRequest = 0,
    timeline = [];
  const comparison = setupComparison();
  const packets = setupReportPackets();
  const capturePickers = [
    { button: el('import'), input: el('file'), inspect: false },
    { button: el('openCaptureFile'), input: el('dissectorCaptureFile'), inspect: true },
    { button: el('importOriginalCapture'), input: el('originalCaptureFile'), inspect: true },
  ];
  const pageSize = 20;
  const name = (r) => r.title || r.interfaceName;
  function cell(row, value) {
    const td = row.insertCell();
    td.textContent = value;
    return td;
  }
  function showActivity(activity) {
    const findings = activity?.findings || [];
    el('activityTable').hidden = !findings.length;
    const rows = el('activityRows');
    rows.replaceChildren();
    const description = activity == null ? 'Reimport the capture to evaluate activity rules.'
      : findings.length ? 'Showing ' + findings.length + ' of ' + activity.matchingWindows + ' matching windows.'
      : 'No TCP fan-out rule matched.';
    el('activitySummary').textContent = description +
      (activity?.trackingLimited ? ' Tracking limit reached; coverage is partial.' : '');
    for (const f of findings) {
      const row = rows.insertRow();
      const hosts = f.pattern === 'host-fanout';
      for (const value of [hosts ? 'Many hosts on one port' : 'Many ports on one host',
        f.source, hosts ? 'TCP port ' + f.port : f.target,
        f.distinctCount + (f.countCapped ? '+' : '') + (hosts ? ' hosts' : ' ports'),
        new Date(f.minuteUtc).toISOString().slice(0, 19).replace('T', ' ')]) cell(row, value);
    }
  }
  function plot() {
    if (!selected?.analysis) return;
    const start = timeline[0]?.[0] ?? 0;
    chart(el('history'), timeline, start, (timeline.at(-1)?.[0] ?? start) + 1000, true);
  }
  function show(report) {
    if (selected?.id !== report?.id) packets.close();
    selected = report;
    el('detail').hidden = !report;
    for (const row of el('rows').rows)
      row.classList.toggle('selected', row.dataset.id === report?.id);
    if (!report) return;
    el('title').textContent = name(report);
    el('meta').textContent = [
      report.interfaceName,
      date(report.startedUtc),
      number(report.packets) + ' packets',
      bytes(report.capturedBytes),
      report.filter,
    ]
      .filter(Boolean)
      .join(' · ');
    el('notes').textContent = report.notes || '';
    const a = report.analysis;
    el('analysis').hidden = !a;
    el('legacy').hidden = !!a;
    if (!a) return;
    showActivity(a.activity);
    const endpointCells = [];
    function endpoint(row, address, label = address) {
      endpointCells.push([cell(row, label), address]);
    }
    el('protocols').replaceChildren();
    for (const [key, value] of Object.entries(a.protocolPackets)) {
      const badge = document.createElement('span');
      badge.textContent = key.toUpperCase() + '  ' + number(value);
      el('protocols').append(badge);
    }
    timeline = a.timeline.map((p) => [p.unixSecond * 1000, p.capturedBytes]);
    plot();
    el('pairs').replaceChildren();
    for (const pair of a.topConversations) {
      const row = el('pairs').insertRow();
      endpoint(row, pair.endpointA);
      endpoint(row, pair.endpointB);
      cell(row, number(pair.packets));
      cell(row, number(pair.capturedBytes));
    }
    if (!a.topConversations.length) cell(el('pairs').insertRow(), 'No IP conversations');

    const flows = a.transportConversations;
    const table = el('serviceRows');
    table.replaceChildren();
    el('serviceTable').hidden = !flows?.length;
    el('serviceNote').textContent = flows == null
      ? 'This report has no port data. Reimport the original capture to see service hints.'
      : flows.length
        ? 'Top endpoint pairs by captured bytes. Names are conventional port assignments from the analyzer host.'
        : 'No readable TCP or UDP headers in this capture.';
    for (const flow of flows || []) {
      const row = table.insertRow();
      cell(row, flow.transport.toUpperCase());
      endpoint(row, flow.endpointA.address, socketLabel(flow.endpointA, flow.serviceA));
      endpoint(row, flow.endpointB.address, socketLabel(flow.endpointB, flow.serviceB));
      cell(row, number(flow.packets));
      cell(row, number(flow.capturedBytes));
    }
    showEndpointLabels(report, endpointCells);
  }
  async function open(id) {
    const token = ++detailRequest;
    try {
      const r = await api('reports/' + id);
      if (token === detailRequest) {
        show(r);
        el('detail').scrollIntoView({ block: 'nearest' });
      }
    } catch (e) {
      if (token === detailRequest) notice(e.message);
    }
  }
  async function load() {
    const token = ++listRequest;
    try {
      const page = await api('reports?offset=' + offset + '&limit=' + (pageSize + 1));
      if (token !== listRequest) return;
      if (offset && !page.length) {
        offset -= pageSize;
        return load();
      }
      el('rows').replaceChildren();
      for (const report of page.slice(0, pageSize)) {
        const row = el('rows').insertRow();
        row.dataset.id = report.id;
        row.classList.toggle('selected', report.id === selected?.id);
        comparison.addCheckbox(row.insertCell(), report);
        const button = document.createElement('button');
        button.textContent = name(report);
        button.onclick = () => open(report.id);
        row.insertCell().append(button);
        for (const v of [
          report.interfaceName,
          date(report.startedUtc),
          number(report.packets),
          bytes(report.capturedBytes),
        ])
          cell(row, v);
      }
      el('empty').hidden = !!page.length;
      el('prev').disabled = !offset;
      el('next').disabled = page.length <= pageSize;
      el('pageLabel').textContent = page.length
        ? offset + 1 + '–' + (offset + Math.min(pageSize, page.length))
        : '';
    } catch (e) {
      if (token === listRequest) notice(e.message);
    }
  }
  function saved(report) {
    ++detailRequest;
    offset = 0;
    show(report);
    if (location.hash === '#reports') load();
    else location.hash = 'reports';
  }
  el('prev').onclick = () => {
    offset = Math.max(0, offset - pageSize);
    load();
  };
  el('next').onclick = () => {
    offset += pageSize;
    load();
  };
  async function importCapture(file, inspect) {
    for (const { button } of capturePickers) button.disabled = true;
    packets.close();
    notice('Importing capture…');
    try {
      if (file.size > 512 * 1024 * 1024) throw new Error('Choose a capture up to 512 MiB.');
      const report = await api('captures/import?name=' + encodeURIComponent(file.name), {
        method: 'POST',
        body: file,
      });
      saved(report);
      notice();
      if (inspect) packets.open(report);
    } catch (e) {
      notice(e.message);
    } finally {
      for (const { button } of capturePickers) button.disabled = false;
    }
  }
  for (const { button, input, inspect } of capturePickers) {
    button.onclick = () => input.click();
    input.onchange = () => {
      const file = input.files[0];
      input.value = '';
      if (file && !button.disabled) importCapture(file, inspect);
    };
  }
  el('edit').onclick = () => {
    el('editTitle').value = selected.title || '';
    el('editTitle').placeholder = selected.interfaceName;
    el('editNotes').value = selected.notes || '';
    el('editor').showModal();
  };
  el('remove').onclick = () => {
    el('deleteMessage').textContent =
      'Permanently delete “' + name(selected) + '” from report history?' +
      (selected.hasCapture ? ' This also deletes the saved capture file.' : '');
    el('confirm').showModal();
  };
  el('inspectPackets').onclick = () => {
    if (selected) packets.open(selected);
  };
  for (const button of document.querySelectorAll('[data-close]'))
    button.onclick = () => button.closest('dialog').close();
  async function submit(event, action) {
    event.preventDefault();
    const form = event.currentTarget;
    const submit = form.querySelector('button:last-child');
    if (submit.disabled) return;
    ++detailRequest;
    submit.disabled = true;
    try {
      await action();
      notice();
    } catch (e) {
      notice(e.message);
    } finally {
      submit.disabled = false;
      form.closest('dialog').close();
      await load();
    }
  }
  el('editForm').onsubmit = (e) =>
    submit(e, async () => {
      show(
        await api(
          'reports/' + selected.id,
          json('PATCH', { title: el('editTitle').value, notes: el('editNotes').value }),
        ),
      );
    });
  el('deleteForm').onsubmit = (e) =>
    submit(e, async () => {
      await api('reports/' + selected.id, { method: 'DELETE' });
      comparison.remove(selected.id);
      show(null);
    });
  new ResizeObserver(plot).observe(el('history').parentElement);
  return { load, saved, closePackets: packets.close };
}
