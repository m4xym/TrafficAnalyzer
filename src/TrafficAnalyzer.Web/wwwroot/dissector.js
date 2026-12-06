import { api, el, number } from './ui.js';

const maxFrameBytes = 128 * 1024;
export const dissectionStatusText = {
  Complete: 'Frame decoded.',
  Truncated: 'Truncated frame. Showing the available headers and payload.',
  Malformed: 'Invalid header. Showing the decoded layers.',
};

function frameBytes(text) {
  const hex = text.replace(/\s/g, '');
  if (hex.length > maxFrameBytes * 2) throw new Error('The frame exceeds 128 KiB.');
  if (!hex.length || hex.length % 2 !== 0 || /[^a-f\d]/i.test(hex))
    throw new Error('Enter complete hexadecimal bytes.');

  const frame = new Uint8Array(hex.length / 2);
  for (let index = 0; index < frame.length; index++)
    frame[index] = Number.parseInt(hex.slice(index * 2, index * 2 + 2), 16);
  return frame;
}

export function hexDump(binary) {
  const lines = [];
  for (let offset = 0; offset < binary.length; offset += 16) {
    const line = Array.from(binary.slice(offset, offset + 16), (char) =>
      char.charCodeAt(0).toString(16).padStart(2, '0'),
    );
    lines.push(line.join(' '));
  }
  return lines.join('\n');
}

const hexValue = (value, digits = 4) =>
  value == null ? null : '0x' + value.toString(16).padStart(digits, '0');
const byteCount = (value) => number(value) + ' B';

function textElement(tag, value) {
  const element = document.createElement(tag);
  element.textContent = value;
  return element;
}

function headerCard(title, fields, raw) {
  const article = document.createElement('article');
  const list = document.createElement('dl');
  list.className = 'packet-fields';
  for (const [label, value] of fields) {
    if (value != null) list.append(textElement('dt', label), textElement('dd', value));
  }
  const details = document.createElement('details');
  details.append(
    textElement('summary', 'Header bytes'),
    textElement('pre', hexDump(atob(raw))),
  );
  article.append(textElement('h2', title), list, details);
  return article;
}

export function renderDissection(packet, results) {
  results.replaceChildren();
  results.hidden = !packet?.ethernet;
  if (results.hidden) return;

  const { ethernet, ip, tcp, payload, payloadText } = packet;
  const content = el('packetResultTemplate').content.cloneNode(true);
  const headers = content.querySelector('.packet-headers');
  headers.append(headerCard('Ethernet', [
    ['Source MAC', ethernet.source],
    ['Destination MAC', ethernet.destination],
    ['EtherType', hexValue(ethernet.etherType)],
    ['Outer type or length', ethernet.typeOrLength !== ethernet.etherType ? hexValue(ethernet.typeOrLength) : null],
    ['Header length', byteCount(ethernet.headerLength)],
  ], ethernet.bytes));
  if (ip) {
    headers.append(headerCard('IPv' + ip.version, [
      ['Source IP', ip.source],
      ['Destination IP', ip.destination],
      ['Header length', byteCount(ip.headerLength)],
      ['Packet length', byteCount(ip.packetLength)],
      [ip.version === 4 ? 'TTL' : 'Hop limit', ip.hopLimit],
      ['Traffic class', hexValue(ip.trafficClass, 2)],
      ['Protocol', ip.transportProtocol],
      ['Next header', ip.nextHeader !== ip.transportProtocol ? ip.nextHeader : null],
      ['Fragment offset', ip.fragmentOffset || ip.moreFragments ? byteCount(ip.fragmentOffset) : null],
      ['More fragments', ip.moreFragments ? 'Yes' : null],
    ], ip.bytes));
  }
  if (tcp) {
    headers.append(headerCard('TCP', [
      ['Source port', tcp.sourcePort],
      ['Destination port', tcp.destinationPort],
      ['Sequence number', tcp.sequenceNumber],
      ['Acknowledgment', tcp.acknowledgmentNumber],
      ['Flags', tcp.flags.toUpperCase()],
      ['Window size', byteCount(tcp.windowSize)],
      ['Checksum', hexValue(tcp.checksum)],
      ['Urgent pointer', tcp.urgentPointer],
      ['Header length', byteCount(tcp.headerLength)],
    ], tcp.bytes));
  }

  const binary = atob(payload);
  const text = content.querySelector('[data-payload-text]');
  const hex = content.querySelector('[data-payload-hex]');
  content.querySelector('.packet-payload').hidden = !tcp;
  content.querySelector('[data-payload-size]').textContent = byteCount(binary.length);
  text.hidden = !binary.length || payloadText == null;
  text.querySelector('pre').textContent = payloadText ?? '';
  hex.hidden = !binary.length;
  hex.querySelector('pre').textContent = hexDump(binary);
  results.append(content);
}

export function setupDissector() {
  const form = el('dissectForm');
  const input = el('frameHex');
  const submit = el('dissectButton');
  const status = el('dissectStatus');
  const results = el('packetResults');

  function reset() {
    input.removeAttribute('aria-invalid');
    status.textContent = '';
    renderDissection(null, results);
  }
  input.addEventListener('input', reset);
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    if (submit.disabled) return;
    reset();

    let frame;
    try {
      frame = frameBytes(input.value);
    } catch (error) {
      input.setAttribute('aria-invalid', 'true');
      status.textContent = error.message;
      input.focus();
      return;
    }

    input.readOnly = submit.disabled = true;
    status.textContent = 'Dissecting frame…';
    try {
      const packet = await api('packets/dissect', {
        method: 'POST',
        headers: { 'Content-Type': 'application/octet-stream' },
        body: frame,
      });
      renderDissection(packet, results);
      status.textContent = dissectionStatusText[packet.status];
    } catch (error) {
      status.textContent = error.message;
    } finally {
      input.readOnly = submit.disabled = false;
    }
  });
}
