import { api, el, number, plural, socketLabel } from './ui.js';

function text(tag, value, className) {
  const element = document.createElement(tag);
  element.textContent = value;
  if (className) element.className = className;
  return element;
}

function responseLine(response) {
  return [response.statusCode, response.reason].filter(Boolean).join(' ');
}

function message(label, summary, details, openPacket) {
  const article = document.createElement('article');
  article.append(text('h3', label), text('p', summary, 'http-message-line'));
  if (!details) return article;

  const length = details.bodyBytes;
  const attributes = [number(length) + ' ' + plural(length, 'байт', 'байти', 'байтів') + ' у тілі', details.contentType];
  if (!details.complete) attributes.push('Неповне повідомлення');
  article.append(text('p', attributes.filter(Boolean).join(' · '), 'muted'));
  if (details.bodyText !== null) article.append(text('pre', details.bodyText));
  if (details.previewTruncated) article.append(text('p', 'Попередній перегляд тіла обмежено 4 КіБ.', 'muted'));
  if (details.packets.length) {
    const packets = document.createElement('div');
    packets.className = 'http-frame-links';
    packets.append(text('span', details.packetListTruncated ? 'Перші кадри повідомлення' : 'Кадри', 'unit'));
    for (const packetNumber of details.packets) {
      const button = text('button', number(packetNumber));
      button.type = 'button';
      button.setAttribute('aria-label', 'Переглянути кадр ' + number(packetNumber));
      button.onclick = () => openPacket(packetNumber);
      packets.append(button);
    }
    article.append(packets);
  }
  return article;
}

export function setupHttpTransactions(inspectPacket) {
  const dialog = el('httpDialog');
  const rows = el('httpRows');
  const list = el('httpList');
  const messages = el('httpMessages');
  const status = el('httpStatus');
  let active;

  function close() {
    active?.abort();
    if (dialog.open) dialog.close();
  }
  dialog.addEventListener('close', () => {
    if (!dialog.open) active?.abort();
  });

  async function open(report) {
    active?.abort();
    const controller = new AbortController();
    active = controller;
    rows.replaceChildren();
    messages.replaceChildren();
    list.hidden = messages.hidden = true;
    el('httpReportName').textContent = report.title || report.interfaceName;
    dialog.showModal();
    if (!report.hasCapture) {
      status.textContent = 'Імпортуйте вихідний файл через «Переглянути пакети», щоб проаналізувати HTTP-транзакції.';
      return;
    }
    status.textContent = 'Аналіз збереженого захоплення…';

    try {
      const analysis = await api('reports/' + report.id + '/http-transactions', { signal: controller.signal });
      if (controller.signal.aborted) return;
      const count = analysis.transactions.length;
      const summary = [count
        ? number(count) + ' ' + plural(count, 'HTTP-транзакція', 'HTTP-транзакції', 'HTTP-транзакцій')
        : 'Транзакцій незашифрованого HTTP/1.x не відновлено.'];
      if (analysis.incompleteStreams) {
        const streams = analysis.incompleteStreams;
        const description = plural(streams, 'неповний TCP-потік', 'неповні TCP-потоки', 'неповних TCP-потоків');
        summary.push(number(streams) + ' ' + description);
      }
      if (analysis.limited) summary.push('Досягнуто ліміту аналізу. Показано відновлені транзакції.');
      status.textContent = summary.join(' · ');
      if (!analysis.transactions.length) return;

      function openPacket(number) {
        close();
        inspectPacket(report, number);
      }
      for (const { client, server, request, response, responseDelayMs, complete } of analysis.transactions) {
        const row = rows.insertRow();
        const requestLine = request.method + ' ' + request.target;
        const button = text('button', requestLine);
        button.type = 'button';
        button.setAttribute('aria-pressed', 'false');
        button.onclick = () => {
          for (const action of rows.querySelectorAll('button'))
            action.setAttribute('aria-pressed', String(action === button));
          messages.replaceChildren(
            message('Запит', requestLine + ' ' + request.version, request.details, openPacket),
            message('Відповідь', response ? response.version + ' ' + responseLine(response) : 'Відповідь недоступна',
              response?.details, openPacket),
          );
          messages.hidden = false;
        };
        row.insertCell().append(button);
        row.insertCell().textContent = socketLabel(client) + ' → ' + socketLabel(server);
        row.insertCell().textContent = response ? responseLine(response) + (complete ? '' : ' · Неповна') : 'Неповна';
        row.insertCell().textContent = responseDelayMs === null ? '—'
          : number(responseDelayMs, { maximumFractionDigits: 3 }) + ' мс';
      }
      list.hidden = false;
      rows.querySelector('button').click();
    } catch (error) {
      if (!controller.signal.aborted) status.textContent = error.message;
    }
  }
  return { open, close };
}
