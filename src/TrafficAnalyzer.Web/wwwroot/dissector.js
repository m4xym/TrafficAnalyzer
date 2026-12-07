import { api, el, number } from './ui.js';

const maxFrameBytes = 128 * 1024;
export const dissectionStatusText = {
  Complete: 'Кадр декодовано.',
  Truncated: 'Кадр обрізано. Показано доступні заголовки й корисне навантаження.',
  Malformed: 'Некоректний заголовок. Показано декодовані рівні.',
};

function frameBytes(text) {
  const hex = text.replace(/\s/g, '');
  if (hex.length > maxFrameBytes * 2) throw new Error('Розмір кадру перевищує 128 КіБ.');
  if (!hex.length || hex.length % 2 !== 0 || /[^a-f\d]/i.test(hex))
    throw new Error('Введіть по дві шістнадцяткові цифри на кожен байт.');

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
const byteCount = (value) => number(value) + ' Б';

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
    textElement('summary', 'Байти заголовка'),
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
    ['MAC-адреса джерела', ethernet.source],
    ['MAC-адреса призначення', ethernet.destination],
    ['EtherType', hexValue(ethernet.etherType)],
    ['Зовнішній тип або довжина', ethernet.typeOrLength !== ethernet.etherType ? hexValue(ethernet.typeOrLength) : null],
    ['Довжина заголовка', byteCount(ethernet.headerLength)],
  ], ethernet.bytes));
  if (ip) {
    headers.append(headerCard('IPv' + ip.version, [
      ['IP-адреса джерела', ip.source],
      ['IP-адреса призначення', ip.destination],
      ['Довжина заголовка', byteCount(ip.headerLength)],
      ['Довжина пакета', byteCount(ip.packetLength)],
      [ip.version === 4 ? 'TTL' : 'Ліміт переходів', ip.hopLimit],
      ['Клас трафіку', hexValue(ip.trafficClass, 2)],
      ['Протокол', ip.transportProtocol],
      ['Наступний заголовок', ip.nextHeader !== ip.transportProtocol ? ip.nextHeader : null],
      ['Зміщення фрагмента', ip.fragmentOffset || ip.moreFragments ? byteCount(ip.fragmentOffset) : null],
      ['Є наступні фрагменти', ip.moreFragments ? 'Так' : null],
    ], ip.bytes));
  }
  if (tcp) {
    headers.append(headerCard('TCP', [
      ['Порт джерела', tcp.sourcePort],
      ['Порт призначення', tcp.destinationPort],
      ['Порядковий номер', tcp.sequenceNumber],
      ['Номер підтвердження', tcp.acknowledgmentNumber],
      ['Прапорці', tcp.flags.toUpperCase()],
      ['Розмір вікна', byteCount(tcp.windowSize)],
      ['Контрольна сума', hexValue(tcp.checksum)],
      ['Вказівник термінових даних', tcp.urgentPointer],
      ['Довжина заголовка', byteCount(tcp.headerLength)],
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
    status.textContent = 'Декодування кадру…';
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
