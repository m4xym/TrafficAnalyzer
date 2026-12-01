export const el = (id) => document.getElementById(id);
export const number = (n) => n.toLocaleString();
export function bytes(n) {
  const i = n > 0 ? Math.min(4, Math.floor(Math.log2(n) / 10)) : 0;
  return (
    (n / 1024 ** i).toLocaleString(undefined, { maximumFractionDigits: 1 }) +
    ' ' +
    ['B', 'KiB', 'MiB', 'GiB', 'TiB'][i]
  );
}
export const utcTime = (value) =>
  Date.parse(/[Zz]|[+-]\d\d:\d\d$/.test(value) ? value : value + 'Z');
export const date = (value) => new Date(utcTime(value)).toLocaleString();
export function notice(message = '') {
  el('notice').textContent = message;
  el('notice').hidden = !message;
}
export async function api(path, options) {
  const response = await fetch('/api/' + path, { cache: 'no-store', ...options });
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    throw new Error(
      body.error || body.detail || body.title || 'Request failed (' + response.status + ')',
    );
  }
  return response.status === 204 ? null : response.json();
}
export const json = (method, body) => ({
  method,
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify(body),
});
