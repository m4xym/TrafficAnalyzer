import { dissectionStatusText, hexDump, renderDissection } from './dissector.js';
import { api, date, el, number } from './ui.js';

const pageSize = 25;
const previewBytes = 64 * 1024;

export function setupReportPackets() {
  const dialog = el('reportPacketsDialog');
  const list = el('packetList');
  const rows = el('packetRows');
  const previous = el('previousPackets');
  const next = el('nextPackets');
  const jump = el('packetJump');
  const jumpButton = jump.querySelector('button');
  const input = el('packetNumber');
  const pageStatus = el('packetPageStatus');
  const importOriginal = el('importOriginalCapture');
  const framePanel = el('reportFrame');
  const frameStatus = el('reportFrameStatus');
  const dissection = el('reportDissection');
  const download = el('downloadFrame');
  const raw = el('reportFrameBytes');
  const rawText = raw.querySelector('pre');
  let reportId, frame, pageRequest, frameRequest;
  let offset = 0;
  let total = 0;

  function select(number) {
    for (const button of rows.querySelectorAll('button'))
      button.setAttribute('aria-pressed', String(Number(button.dataset.packet) === number));
  }

  function clearFrame() {
    frameRequest?.abort();
    frame = null;
    framePanel.hidden = true;
    frameStatus.textContent = '';
    raw.hidden = true;
    raw.open = false;
    rawText.textContent = '';
    download.hidden = true;
    download.removeAttribute('href');
    renderDissection(null, dissection);
    select(null);
  }

  async function inspect(packetNumber) {
    clearFrame();
    const request = new AbortController();
    frameRequest = request;
    select(packetNumber);
    el('reportFrameTitle').textContent = 'Packet ' + number(packetNumber);
    frameStatus.textContent = 'Reading packet…';
    framePanel.hidden = false;
    framePanel.scrollIntoView({ block: 'nearest' });
    try {
      const packet = await api('reports/' + reportId + '/packets/' + packetNumber,
        { signal: request.signal });
      if (request.signal.aborted) return;
      frame = packet;
      download.href = 'data:application/octet-stream;base64,' + packet.frameBytes;
      download.download = 'frame-' + packet.info.number + '.bin';
      download.hidden = false;
      raw.hidden = false;
      renderDissection(packet.dissection, dissection);
      frameStatus.textContent = packet.dissection
        ? dissectionStatusText[packet.dissection.status]
        : packet.info.linkType + ' frame. View or download the captured bytes.';
    } catch (error) {
      if (!request.signal.aborted) frameStatus.textContent = error.message;
    }
  }

  function setPager(busy) {
    previous.disabled = busy || offset === 0;
    next.disabled = busy || offset + pageSize >= total;
    jumpButton.disabled = busy || total === 0;
    list.inert = busy;
  }

  async function loadPage(skip) {
    pageRequest?.abort();
    clearFrame();
    const request = new AbortController();
    pageRequest = request;
    pageStatus.textContent = 'Loading packets…';
    setPager(true);
    try {
      const page = await api('reports/' + reportId + '/packets?offset=' + skip + '&limit=' + pageSize,
        { signal: request.signal });
      if (request.signal.aborted) return;
      offset = skip;
      total = page.total;
      input.max = total;
      rows.replaceChildren();
      for (const packet of page.packets) {
        const row = rows.insertRow();
        const button = document.createElement('button');
        button.textContent = number(packet.number);
        button.dataset.packet = packet.number;
        button.setAttribute('aria-label', 'Inspect packet ' + packet.number);
        button.setAttribute('aria-pressed', 'false');
        button.onclick = () => inspect(packet.number);
        row.insertCell().append(button);
        for (const value of [date(packet.timestampUtc), packet.linkType, number(packet.capturedBytes)])
          row.insertCell().textContent = value;
      }
      const count = page.packets.length;
      list.hidden = !count;
      el('packetPager').hidden = !count;
      el('packetPageRange').textContent = count
        ? number(offset + 1) + '–' + number(offset + count) + ' of ' + number(total)
        : '';
      pageStatus.textContent = count ? '' : 'No packets in this capture.';
    } catch (error) {
      if (!request.signal.aborted) pageStatus.textContent = error.message;
    } finally {
      if (!request.signal.aborted) setPager(false);
    }
  }

  previous.onclick = () => loadPage(Math.max(0, offset - pageSize));
  next.onclick = () => loadPage(offset + pageSize);
  jump.onsubmit = (event) => {
    event.preventDefault();
    if (!jumpButton.disabled) inspect(input.valueAsNumber);
  };
  raw.addEventListener('toggle', () => {
    if (!raw.open || !frame || rawText.textContent) return;
    const binary = atob(frame.frameBytes.slice(0, Math.ceil(previewBytes / 3) * 4)).slice(0, previewBytes);
    const caption = el('framePreviewLimit');
    caption.hidden = frame.info.capturedBytes <= binary.length;
    caption.textContent = caption.hidden ? '' : 'Showing the first ' + number(binary.length) + ' bytes.';
    rawText.textContent = hexDump(binary);
  });

  function cancel() {
    pageRequest?.abort();
    clearFrame();
  }
  dialog.addEventListener('close', () => {
    if (!dialog.open) cancel();
  });
  return {
    open(report) {
      cancel();
      reportId = report.id;
      offset = total = 0;
      input.value = '';
      rows.replaceChildren();
      list.hidden = true;
      el('packetPager').hidden = true;
      el('packetReportName').textContent = report.title || report.interfaceName;
      importOriginal.hidden = report.hasCapture !== false;
      dialog.showModal();
      if (report.hasCapture) {
        loadPage(0);
      } else {
        pageStatus.textContent = report.hasCapture === false
          ? 'Import the original PCAP or PCAPNG to inspect its packets. This creates a new report.'
          : 'Restart the updated TrafficAnalyzer server to enable packet inspection.';
      }
    },
    close() {
      if (!dialog.open) return;
      cancel();
      dialog.close();
    },
  };
}
