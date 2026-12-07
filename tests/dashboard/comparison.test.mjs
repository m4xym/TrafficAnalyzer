import test from 'node:test';
import assert from 'node:assert/strict';
import { comparisonRows, timeline } from '../../src/TrafficAnalyzer.Web/wwwroot/comparison-data.js';

const capture = {
  startedUtc: '2023-11-14T22:13:20Z',
  endedUtc: '2023-11-14T22:13:22Z',
  packets: 6,
  capturedBytes: 277,
  analysis: {
    protocolPackets: { tcp: 2, udp: 1, icmp: 1, other: 2 },
    timeline: [54, 112, 111].map((capturedBytes, i) => ({
      unixSecond: 1700000000 + i,
      capturedBytes,
    })),
  },
};
test('equal measurements have zero differences', () => {
  const rows = comparisonRows(capture, structuredClone(capture));
  assert.ok(rows.every((row) => row.delta === 0));
  assert.equal(rows.find((row) => row.label === 'Середня швидкість трафіку').a, 138.5);
});
test('missing analysis, empty captures and instantaneous captures', () => {
  const b = {
    ...capture,
    endedUtc: capture.startedUtc,
    packets: 0,
    capturedBytes: 0,
    analysis: null,
  };
  const rows = comparisonRows(capture, b);
  assert.equal(rows[1].delta, -6);
  assert.equal(rows[2].delta, -277);
  for (const row of rows.slice(3)) assert.equal(row.delta, null);
  assert.deepEqual(timeline(b), []);
});
test('microsecond durations survive timestamp parsing', () => {
  const b = {
    ...capture,
    startedUtc: '2023-11-14T22:13:20.000100',
    endedUtc: '2023-11-14T22:13:20.000600',
  };
  assert.equal(comparisonRows(b, b)[0].a, 0.0005);
});
test('protocol differences use percentage points', () => {
  const b = {
    ...capture,
    analysis: { ...capture.analysis, protocolPackets: { tcp: 3, udp: 1, icmp: 1, other: 1 } },
  };
  assert.ok(Math.abs(comparisonRows(capture, b)[5].delta - 100 / 6) < 1e-10);
});
test('elapsed buckets include silence without allocating one point per quiet second', () => {
  const b = {
    ...capture,
    startedUtc: '2023-11-14T22:13:19Z',
    endedUtc: '2023-11-14T22:13:25Z',
    analysis: { timeline: [capture.analysis.timeline[0], capture.analysis.timeline[2]] },
  };
  assert.deepEqual(timeline(b), [
    [0, 0],
    [1, 0],
    [1, 54],
    [2, 54],
    [2, 0],
    [3, 0],
    [3, 111],
    [4, 111],
    [4, 0],
    [6, 0],
  ]);
});
