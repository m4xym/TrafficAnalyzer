export const el = (id) => document.getElementById(id);
export const locale = 'uk-UA';
export const number = (n, options) => n.toLocaleString(locale, options);
const pluralRules = new Intl.PluralRules(locale);
export function plural(n, one, few, many) {
  return { one, few, many, other: many }[pluralRules.select(n)];
}
export function bytes(n) {
  const i = n > 0 ? Math.min(4, Math.floor(Math.log2(n) / 10)) : 0;
  return number(n / 1024 ** i, { maximumFractionDigits: 1 }) + ' ' + ['Б', 'КіБ', 'МіБ', 'ГіБ', 'ТіБ'][i];
}
export const utcTime = (value) =>
  Date.parse(/[Zz]|[+-]\d\d:\d\d$/.test(value) ? value : value + 'Z');
export const date = (value, options) => new Date(utcTime(value)).toLocaleString(locale, options);
export function socketLabel({ address, port }, service) {
  const host = address.includes(':') ? '[' + address + ']' : address;
  return host + ':' + port + (service ? ' · ' + service : '');
}
export function notice(message = '') {
  el('notice').textContent = message;
  el('notice').hidden = !message;
}

const apiErrors = new Map([
  ['interfaceName is required.', 'Виберіть мережевий інтерфейс.'],
  ['Stop and save the current session first.', 'Спочатку зупиніть і збережіть поточне захоплення.'],
  ['Capture permission denied', 'Бракує дозволу на захоплення. Зупиніть сервер і запустіть його командою bash scripts/run-live.sh, щоб надати CAP_NET_RAW.'],
  ['Capture setup failed', 'Не вдалося почати захоплення. Перевірте інтерфейс і фільтр. Подробиці є в журналі сервера.'],
  ['Check the capture directory permissions and available disk space.', 'Не вдалося створити файл захоплення. Перевірте права доступу до каталогу й вільне місце на диску.'],
  ['Capture finalization failed. Retry stop using the same session ID.', 'Не вдалося завершити захоплення. Повторіть зупинення.'],
  ['The report is pending save. Retry stop using the same session ID.', 'Звіт очікує збереження. Повторіть збереження.'],
  ['Stop requires retry', 'Не вдалося зупинити захоплення. Спробуйте ще раз.'],
  ['Supply a capture name of 1 to 255 characters.', 'Назва файлу захоплення має містити від 1 до 255 символів.'],
  ['Invalid or unsupported capture file.', 'Файл захоплення пошкоджений або має непідтримуваний формат.'],
  ['Supply the bytes of one Ethernet frame.', 'Введіть байти одного кадру Ethernet.'],
  ['The frame exceeds 128 KiB.', 'Розмір кадру перевищує 128 КіБ.'],
  ['Send an object containing title or notes.', 'Укажіть назву або нотатки звіту.'],
  ['Only title and notes may be edited.', 'Редагувати можна назву й нотатки звіту.'],
  ['title exceeds 160 characters.', 'Назва звіту перевищує 160 символів.'],
  ['notes exceeds 4000 characters.', 'Нотатки перевищують 4000 символів.'],
  ["Reimport the original capture to inspect this report's packets.", 'Імпортуйте вихідний файл захоплення, щоб переглянути пакети.'],
  ['The saved capture could not be read.', 'Не вдалося прочитати збережений файл захоплення.'],
  ['The saved capture file is unavailable.', 'Збережений файл захоплення недоступний.'],
  ['Supply a specific IPv4 or IPv6 address.', 'Укажіть адресу IPv4 або IPv6.'],
  ['Hostname resolver busy. Try again shortly.', 'Служба пошуку імен вузлів зайнята. Спробуйте трохи згодом.'],
  ['Hostname lookup timed out.', 'Час очікування відповіді на пошук імені вузла вичерпано.'],
  ['System resolver unavailable. Try again.', 'Системна служба пошуку імен вузлів недоступна. Спробуйте ще раз.'],
  ['Supply up to 40 addresses.', 'Можна вказати до 40 адрес.'],
  ['Invalid IP address.', 'Некоректна IP-адреса.'],
]);

export async function api(path, options) {
  const response = await fetch('/api/' + path, { cache: 'no-store', ...options }).catch((error) => {
    if (error.name === 'AbortError') throw error;
    throw new Error('Не вдалося з’єднатися із сервером.', { cause: error });
  });
  if (response.status === 204) return null;

  const body = await response.json().catch((error) => {
    if (error.name === 'AbortError') throw error;
    if (response.ok) throw new Error('Сервер повернув некоректну відповідь.', { cause: error });
    return null;
  });
  if (response.ok) return body;

  const detail = body?.error || body?.detail || body?.title;
  throw new Error(
    apiErrors.get(detail) || apiErrors.get(body?.title) || 'Не вдалося виконати запит (HTTP ' + response.status + ').',
    { cause: detail },
  );
}
export const json = (method, body) => ({
  method,
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify(body),
});
