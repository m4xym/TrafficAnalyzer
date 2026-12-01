// Both charts use capture timestamps. Missing live intervals stay disconnected.
export function chart(canvas, points, start, end, bars = false) {
  const width = canvas.clientWidth,
    height = canvas.clientHeight;
  if (!width || !height) return;
  const scale = window.devicePixelRatio || 1;
  canvas.width = Math.round(width * scale);
  canvas.height = Math.round(height * scale);
  const ctx = canvas.getContext('2d');
  ctx.scale(scale, scale);
  const left = 50,
    right = width - 8,
    bottom = height - 23,
    top = 10;
  let max = 1;
  for (const p of points) if (p && p[0] >= start) max = Math.max(max, p[1]);
  ctx.font = '11px monospace';
  for (let i = 0; i <= 4; i++) {
    const y = top + ((bottom - top) * i) / 4;
    ctx.strokeStyle = '#dde7e0';
    ctx.beginPath();
    ctx.moveTo(left, y);
    ctx.lineTo(right, y);
    ctx.stroke();
    ctx.fillStyle = '#50645b';
    ctx.fillText(
      new Intl.NumberFormat(undefined, { notation: 'compact', maximumFractionDigits: 1 }).format(
        max * (1 - i / 4),
      ),
      2,
      y + 4,
    );
  }
  const clock = (t) => new Date(t).toLocaleTimeString(undefined, { hour12: false });
  ctx.fillText(clock(start), left, height - 3);
  ctx.textAlign = 'right';
  ctx.fillText(clock(end), right, height - 3);
  ctx.strokeStyle = '#087756';
  ctx.fillStyle = '#379470';
  ctx.lineWidth = 2;
  let connected = false;
  ctx.beginPath();
  for (const p of points) {
    if (!p || p[0] < start) {
      connected = false;
      continue;
    }
    const x = left + ((right - left) * (p[0] - start)) / Math.max(1, end - start);
    const y = bottom - ((bottom - top) * p[1]) / max;
    if (bars) ctx.fillRect(x, y, Math.max(1, ((right - left) * 1000) / (end - start)), bottom - y);
    else if (connected) ctx.lineTo(x, y);
    else {
      ctx.moveTo(x, y);
      ctx.fillRect(x - 1, y - 1, 2, 2);
    }
    connected = true;
  }
  if (!bars) ctx.stroke();
}
