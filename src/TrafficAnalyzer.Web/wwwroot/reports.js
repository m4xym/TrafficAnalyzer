import { showEndpointLabels } from './endpoint-labels.js';
import { api, bytes, date, el, json, notice, number, plural, socketLabel } from './ui.js';
import { chart } from './chart.js';

import { setupComparison } from './comparison.js';
import { setupReportPackets } from './report-packets.js';
import { setupHttpTransactions } from './http-transactions.js';

export function setupReports() {
  let offset = 0,
    selected = null,
    listRequest = 0,
    detailRequest = 0,
    timeline = [];
  const comparison = setupComparison();
  const packets = setupReportPackets();
  const http = setupHttpTransactions(packets.open);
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
    const description = activity == null ? 'Повторно імпортуйте файл захоплення, щоб перевірити правила активності.'
      : findings.length
        ? 'Хвилини зі збігами · ' + number(findings.length) + ' із ' + number(activity.matchingWindows)
        : 'Підозрілих серій TCP SYN не виявлено.';
    el('activitySummary').textContent = description +
      (activity?.trackingLimited ? ' Дані неповні через ліміт відстеження.' : '');
    for (const f of findings) {
      const row = rows.insertRow();
      const hosts = f.pattern === 'host-fanout';
      const count = f.distinctCount;
      const targets = hosts ? plural(count, 'вузол', 'вузли', 'вузлів') : plural(count, 'порт', 'порти', 'портів');
      for (const value of [hosts ? 'Багато вузлів на одному порту' : 'Багато портів на одному вузлі',
        f.source, hosts ? 'Порт TCP ' + f.port : f.target,
        number(count) + (f.countCapped ? '+' : '') + ' ' + targets,
        date(f.minuteUtc, { timeZone: 'UTC' })]) cell(row, value);
    }
  }
  function plot() {
    if (!selected?.analysis) return;
    const start = timeline[0]?.[0] ?? 0;
    chart(el('history'), timeline, start, (timeline.at(-1)?.[0] ?? start) + 1000, true);
  }
  function closeInspectors() {
    packets.close();
    http.close();
  }
  function show(report) {
    if (selected?.id !== report?.id) closeInspectors();
    selected = report;
    el('detail').hidden = !report;
    for (const row of el('rows').rows)
      row.classList.toggle('selected', row.dataset.id === report?.id);
    if (!report) return;
    el('title').textContent = name(report);
    el('meta').textContent = [
      report.interfaceName,
      date(report.startedUtc),
      number(report.packets) + ' ' + plural(report.packets, 'пакет', 'пакети', 'пакетів'),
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
      badge.textContent = (key === 'other' ? 'ІНШІ' : key.toUpperCase()) + '  ' + number(value);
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
    if (!a.topConversations.length) cell(el('pairs').insertRow(), 'Обміну між IP-адресами не зафіксовано.');

    const flows = a.transportConversations;
    const table = el('serviceRows');
    table.replaceChildren();
    el('serviceTable').hidden = !flows?.length;
    el('serviceNote').textContent = flows == null
      ? 'У звіті немає даних про порти. Імпортуйте вихідний файл захоплення, щоб переглянути назви служб.'
      : flows.length
        ? 'Найактивніші пари кінцевих точок за обсягом трафіку. Назви служб відповідають типовим призначенням портів на сервері аналізатора.'
        : 'У файлі захоплення немає доступних для декодування заголовків TCP або UDP.';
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
        ? number(offset + 1) + '–' + number(offset + Math.min(pageSize, page.length))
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
    notice('Імпорт захоплення…');
    try {
      if (file.size > 512 * 1024 * 1024) throw new Error('Виберіть файл захоплення розміром до 512 МіБ.');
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
      'Остаточно видалити звіт «' + name(selected) + '»?' +
      (selected.hasCapture ? ' Збережений файл захоплення також буде видалено.' : '');
    el('confirm').showModal();
  };
  el('inspectPackets').onclick = () => {
    if (selected) packets.open(selected);
  };
  el('inspectHttp').onclick = () => {
    if (selected) http.open(selected);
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
  return { load, saved, closeInspectors };
}
