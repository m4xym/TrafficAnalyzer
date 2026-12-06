import { api, bytes, el, json, notice, number, utcTime } from './ui.js';
import { chart } from './chart.js';

export function setupLive(onSaved) {
  let status = { state: 'unknown' },
    previous = null,
    samples = [],
    busy = false,
    revision = 0;
  const labels = {
    unknown: 'Checking status',
    idle: 'Idle',
    running: 'Capturing',
    stopping: 'Stopping',
    pendingSave: 'Pending save',
  };
  function render() {
    const idle = status.state === 'idle';
    el('state').textContent = labels[status.state];
    el('state').classList.toggle('active', status.state === 'running');
    el('capture').textContent =
      { running: 'Stop and save', stopping: 'Retry stop', pendingSave: 'Retry save' }[
        status.state
      ] || 'Start capture';
    el('capture').disabled = busy || status.state === 'unknown' || (idle && !el('iface').value);
    el('iface').disabled = el('filter').disabled = busy || !idle;
    el('packets').textContent = previous ? number(previous.packets) : '—';
    el('bytes').textContent = previous ? bytes(previous.capturedBytes) : '—';
    const seconds = previous
      ? Math.max(
          0,
          Math.floor((utcTime(previous.sampledUtc) - utcTime(previous.startedUtc)) / 1000),
        )
      : 0;
    el('elapsed').textContent = previous
      ? [Math.floor(seconds / 3600), Math.floor(seconds / 60) % 60, seconds % 60]
          .map((v) => String(v).padStart(2, '0'))
          .join(':')
      : '—';
    const end = previous ? utcTime(previous.sampledUtc) : Date.now();
    chart(el('rate'), samples, end - 60000, end);
    el('plotHint').hidden = samples.some(Boolean);
    el('plotHint').textContent = idle ? 'Waiting for capture' : 'Waiting for samples';
  }
  function accept(s) {
    if (s.sessionId !== status.sessionId) return;
    const now = utcTime(s.sampledUtc);
    if (previous) {
      const dt = now - utcTime(previous.sampledUtc);
      if (dt <= 0) return;
      if (dt <= 3500) samples.push([now, (1000 * (s.capturedBytes - previous.capturedBytes)) / dt]);
      else samples.push(null);
    }
    previous = s;
    samples = samples.slice(-150);
    if (![...el('iface').options].some((o) => o.value === s.interfaceName))
      el('iface').add(new Option(s.interfaceName, s.interfaceName));
    el('iface').value = s.interfaceName;
    render();
  }
  async function sync() {
    const token = ++revision;
    const next = await api('captures/status');
    if (token !== revision) return;
    if (next.sessionId !== status.sessionId) {
      previous = null;
      samples = [];
    }
    status = next;
    if (next.sessionId) el('filter').value = next.filter || '';
    render();
    if (status.sessionId && (!previous || hub.state !== 'Connected')) {
      const s = await api('captures/current');
      if (s && token === revision) accept(s);
    }
  }
  el('iface').onchange = render;
  el('captureForm').onsubmit = async (event) => {
    event.preventDefault();
    if (busy) return;
    busy = true;
    ++revision;
    render();
    notice();
    try {
      if (status.state === 'idle') {
        const s = await api(
          'captures',
          json('POST', { interfaceName: el('iface').value, filter: el('filter').value || null }),
        );
        status = { sessionId: s.sessionId, state: 'running' };
        previous = null;
        samples = [];
        accept(s);
      } else {
        const r = await api('captures/' + status.sessionId + '/stop', { method: 'POST' });
        onSaved(r);
        if (!r.hasCapture)
          notice('The live report was saved as a summary. Check the server log for the PCAP error.');
      }
    } catch (e) {
      notice(e.message);
    } finally {
      try {
        await sync();
      } catch (e) {
        notice(e.message);
      }
      busy = false;
      render();
    }
  };
  const hub = new signalR.HubConnectionBuilder()
    .withUrl('/hubs/traffic')
    .withAutomaticReconnect()
    .build();
  function connection(text) {
    el('connection').textContent = text;
    el('indicator').classList.toggle('on', text === 'Connected');
  }
  function lost() {
    previous = null;
    samples.push(null);
    connection('Reconnecting');
    render();
  }
  hub.on('snapshot', (s) => {
    if (!busy && s.sessionId === status.sessionId) accept(s);
  });
  hub.onreconnecting(lost);
  hub.onreconnected(() => {
    connection('Connected');
    sync().catch((e) => notice(e.message));
  });
  hub.onclose(() => {
    lost();
    setTimeout(connect, 3000);
  });
  async function connect() {
    try {
      await hub.start();
    } catch {
      connection('Reconnecting');
      setTimeout(connect, 3000);
      return;
    }
    previous = null;
    samples.push(null);
    connection('Connected');
    sync().catch((e) => notice(e.message));
  }
  api('interfaces')
    .then((names) => {
      for (const name of names)
        if (![...el('iface').options].some((o) => o.value === name))
          el('iface').add(new Option(name, name));
      if (!el('iface').value && names.length) el('iface').value = names[0];
      if (!names.length) throw new Error('No capture interfaces found.');
      render();
    })
    .catch(() => {
      el('interfacesNote').hidden = false;
      el('interfacesNote').textContent =
        'Interfaces unavailable. Check capture permissions or import a file under Reports.';
    });
  sync().catch((e) => notice(e.message));
  connect();
  setInterval(() => {
    if (!busy)
      sync().catch(() => {
        status = { state: 'unknown' };
        previous = null;
        render();
      });
  }, 4000);
  new ResizeObserver(render).observe(el('rate').parentElement);
}
