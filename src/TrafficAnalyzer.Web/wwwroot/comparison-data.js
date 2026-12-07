import { utcTime } from './ui.js';

// Preserve sub-millisecond timestamps from .NET when computing short durations.
function instant(value) {
  const fraction = value.match(/\.(\d+)/)?.[1] || '';
  return [utcTime(value), Number('0.' + (fraction.slice(3) || '0'))];
}

function duration(report) {
  const [start, subStart] = instant(report.startedUtc);
  const [end, subEnd] = instant(report.endedUtc);
  return (end - start + subEnd - subStart) / 1000;
}

function metrics(report) {
  const seconds = duration(report);
  const counts = report.analysis?.protocolPackets;
  const share = (key) => (counts && report.packets ? (100 * counts[key]) / report.packets : null);
  return [
    seconds,
    report.packets,
    report.capturedBytes,
    seconds > 0 ? report.packets / seconds : null,
    seconds > 0 ? report.capturedBytes / seconds : null,
    ...['tcp', 'udp', 'icmp', 'other'].map(share),
  ];
}

export function comparisonRows(a, b) {
  const left = metrics(a),
    right = metrics(b);
  const fields = [
    ['Тривалість', 'с'],
    ['Пакети', ''],
    ['Захоплені байти', 'Б'],
    ['Середня частота пакетів', 'пак./с'],
    ['Середня швидкість трафіку', 'Б/с'],
    ...['TCP', 'UDP', 'ICMP'].map((name) => ['Частка пакетів ' + name, '%']),
    ['Частка інших пакетів', '%'],
  ];
  return fields.map(([label, unit], i) => ({
    label,
    unit,
    a: left[i],
    b: right[i],
    delta: left[i] == null || right[i] == null ? null : right[i] - left[i],
  }));
}

// Each bucket is the UTC second containing its timestamp. Produce sparse steps,
// including quiet seconds, without allocating an entry for every second of a gap.
export function timeline(report) {
  const buckets = report.analysis?.timeline;
  if (!buckets?.length) return [];
  const origin = Math.min(Math.floor(utcTime(report.startedUtc) / 1000), buckets[0].unixSecond);
  const end = Math.max(1, Math.ceil(utcTime(report.endedUtc) / 1000) - origin);
  const points = [];
  let cursor = 0;
  for (const { unixSecond, capturedBytes } of buckets) {
    const t = unixSecond - origin;
    if (t > cursor) points.push([cursor, 0], [t, 0]);
    points.push([t, capturedBytes], [t + 1, capturedBytes]);
    cursor = t + 1;
  }
  if (cursor < end) points.push([cursor, 0], [end, 0]);
  return points;
}
