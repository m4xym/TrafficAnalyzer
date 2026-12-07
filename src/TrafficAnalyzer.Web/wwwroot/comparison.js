import { api, date, el, locale } from './ui.js';
import { comparisonRows, timeline } from './comparison-data.js';

const format = new Intl.NumberFormat(locale, { maximumSignificantDigits: 7 });
function value(n, unit, signed = false) {
  if (n == null) return '—';
  const suffix = signed && unit === '%' ? ' в. п.' : unit ? ' ' + unit : '';
  return (signed && n > 0 ? '+' : '') + format.format(n) + suffix;
}

function overlay(canvas, series) {
  const w = canvas.clientWidth,
    h = canvas.clientHeight;
  if (!w || !h) return;
  const scale = window.devicePixelRatio || 1;
  canvas.width = Math.round(w * scale);
  canvas.height = Math.round(h * scale);
  const ctx = canvas.getContext('2d');
  ctx.scale(scale, scale);
  let max = 1;
  const end = Math.max(1, ...series.map((line) => line.at(-1)?.[0] || 0));
  for (const line of series) for (const [, n] of line) max = Math.max(n, max);
  const left = 52,
    right = w - 12,
    top = 12,
    bottom = h - 26;
  const x = (n) => left + ((right - left) * n) / end;
  const y = (n) => bottom - ((bottom - top) * n) / max;
  ctx.font = '11px monospace';
  const compact = new Intl.NumberFormat(locale, { notation: 'compact' });
  for (let i = 0; i <= 4; i++) {
    const n = (max * i) / 4;
    ctx.strokeStyle = '#dbe5de';
    ctx.beginPath();
    ctx.moveTo(left, y(n));
    ctx.lineTo(right, y(n));
    ctx.stroke();
    ctx.fillStyle = '#50645b';
    ctx.fillText(compact.format(n), 2, y(n) + 3);
  }
  ctx.fillText('0 с', left, h - 4);
  ctx.textAlign = 'right';
  ctx.fillText(format.format(end) + ' с', right, h - 4);
  series.forEach((line, i) => {
    ctx.strokeStyle = i === 0 ? '#07654c' : '#8346a2';
    ctx.lineWidth = i === 0 ? 3 : 2;
    ctx.setLineDash(i === 0 ? [] : [6, 4]);
    ctx.beginPath();
    line.forEach(([t, n], idx) => (idx ? ctx.lineTo(x(t), y(n)) : ctx.moveTo(x(t), y(n))));
    ctx.stroke();
  });
}

export function setupComparison() {
  const ids = new Set(),
    dialog = el('comparison');
  let request = 0,
    series = [];
  function update() {
    el('compareCount').textContent = [
      'Виберіть звіт A, потім B',
      'Звіт A вибрано · виберіть B',
      'Вибрано обидва звіти',
    ][ids.size];
    el('clearCompare').disabled = ids.size === 0;
    el('compare').disabled = ids.size !== 2;
    for (const box of el('rows').querySelectorAll('input[type=checkbox]')) {
      box.checked = ids.has(box.value);
      box.disabled = ids.size === 2 && !box.checked;
    }
  }
  function draw() {
    if (dialog.open && series.length) overlay(el('compareChart'), series);
  }
  new ResizeObserver(draw).observe(el('compareChart').parentElement);
  dialog.addEventListener('close', () => {
    request++;
    series = [];
  });
  el('clearCompare').onclick = () => {
    ids.clear();
    update();
  };
  el('compare').onclick = async () => {
    const token = ++request;
    el('compareResult').hidden = true;
    el('compareStatus').textContent = 'Завантаження звітів…';
    dialog.showModal();
    try {
      const reports = await Promise.all([...ids].map((id) => api('reports/' + id)));
      if (request !== token || !dialog.open) return;
      reports.forEach((r, i) => {
        el(i ? 'nameB' : 'nameA').textContent =
          (r.title || r.interfaceName) + ' · ' + date(r.startedUtc) + ' · ' + r.id.slice(0, 8);
      });
      const body = el('compareMetrics');
      body.replaceChildren();
      for (const row of comparisonRows(...reports)) {
        const tr = body.insertRow();
        for (const text of [
          row.label,
          value(row.a, row.unit),
          value(row.b, row.unit),
          value(row.delta, row.unit, true),
        ])
          tr.insertCell().textContent = text;
      }
      series = reports.map(timeline);
      const missing = series.flatMap((line, i) => (line.length ? [] : [i ? 'B' : 'A']));
      el('compareChartNote').textContent =
        'Час від початку захоплення, с · A — суцільна лінія, B — пунктирна.' +
        (missing.length ? ' Немає часового ряду для ' + missing.join(' і ') + '.' : '');
      el('compareChart').parentElement.hidden = missing.length === 2;
      el('compareStatus').textContent =
        'Різницю часток протоколів наведено у відсоткових пунктах. Тире позначає недоступне значення.';
      el('compareResult').hidden = false;
      draw();
    } catch (err) {
      if (token === request)
        el('compareStatus').textContent = 'Не вдалося порівняти звіти. ' + err.message;
    }
  };
  return {
    addCheckbox(cell, report) {
      const box = document.createElement('input');
      box.type = 'checkbox';
      box.value = report.id;
      box.setAttribute(
        'aria-label',
        'Вибрати «' + (report.title || report.interfaceName) + '» для порівняння',
      );
      box.checked = ids.has(report.id);
      box.disabled = ids.size === 2 && !box.checked;
      box.onchange = () => {
        if (box.checked) ids.add(report.id);
        else ids.delete(report.id);
        update();
      };
      cell.append(box);
    },
    remove(id) {
      ids.delete(id);
      update();
    },
  };
}
