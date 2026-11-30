/** Wireframe terrain: each recent file is a peak; flagged files rise higher. Purely a visual summary of real rows. */
export function PostureMesh({ peaks }: { peaks: { weight: number }[] }) {
  const cols = 34, rows = 16, width = 520, height = 230;
  const centers = peaks.slice(0, 24).map((peak, index, all) => ({
    x: (index + 0.5) / Math.max(all.length, 1),
    y: 0.35 + 0.4 * ((index * 0.618) % 1),
    h: 0.25 + 0.75 * peak.weight,
  }));
  const height_at = (u: number, v: number) => centers.reduce((sum, c) => sum + c.h * Math.exp(-((u - c.x) ** 2 / 0.006 + (v - c.y) ** 2 / 0.03)), 0)
    + 0.06 * Math.sin(u * 9) * Math.cos(v * 7);
  const project = (u: number, v: number) => {
    const depth = 0.45 + 0.55 * v;
    const x = width / 2 + (u - 0.5) * width * depth * 1.25;
    const y = height * 0.25 + v * height * 0.62 - Math.min(1.4, height_at(u, v)) * 70 * depth;
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  };
  const lines: string[] = [];
  for (let r = 0; r <= rows; r++) lines.push(Array.from({ length: cols + 1 }, (_, c) => project(c / cols, r / rows)).join(' '));
  for (let c = 0; c <= cols; c++) lines.push(Array.from({ length: rows + 1 }, (_, r) => project(c / cols, r / rows)).join(' '));
  return <svg className="mesh" viewBox={`0 0 ${width} ${height}`} preserveAspectRatio="xMidYMid meet" aria-hidden="true">
    <defs><linearGradient id="meshStroke" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor="#b3a5ff" stopOpacity=".9"/><stop offset="100%" stopColor="#4b3fa8" stopOpacity=".25"/></linearGradient></defs>
    {lines.map((points, index) => <polyline key={index} points={points} fill="none" stroke="url(#meshStroke)" strokeWidth={0.7}/>)}
  </svg>;
}

/** Semicircle meter for the LightGBM score against its frozen threshold. */
export function ScoreGauge({ score, threshold }: { score: number | null; threshold: number | null }) {
  const r = 90, cx = 110, cy = 105;
  const point = (t: number) => [cx + r * Math.cos(Math.PI * (1 - t)), cy - r * Math.sin(Math.PI * (1 - t))];
  const arc = (t: number) => { const [x, y] = point(t); return `M${cx - r},${cy} A${r},${r} 0 0 1 ${x.toFixed(2)},${y.toFixed(2)}`; };
  const clamp = (value: number) => Math.max(0.001, Math.min(1, value));
  const [tx, ty] = threshold != null ? point(clamp(threshold)) : [0, 0];
  const [ix, iy] = threshold != null ? [cx + (r - 22) * Math.cos(Math.PI * (1 - clamp(threshold))), cy - (r - 22) * Math.sin(Math.PI * (1 - clamp(threshold)))] : [0, 0];
  return <svg viewBox="0 0 220 120" role="img" aria-label={score == null ? '模型未给出分数' : `模型分数 ${score.toFixed(3)}，阈值 ${threshold}`}>
    <defs><linearGradient id="gaugeGradient"><stop offset="0%" stopColor="#4b3fa8"/><stop offset="100%" stopColor="#b3a5ff"/></linearGradient></defs>
    <path className="track" d={arc(1)} fill="none" strokeWidth={26}/>
    {score != null && <path className="value" d={arc(clamp(score))} fill="none" strokeWidth={26}/>}
    {threshold != null && <line className="needle" x1={ix} y1={iy} x2={tx + (tx - cx) * 0.18} y2={ty + (ty - cy) * 0.18}/>}
    <text x={cx} y={cy - 18} textAnchor="middle" fill="white" fontSize="22" fontFamily="var(--mono)">{score == null ? '—' : score.toFixed(3)}</text>
    <text x={cx} y={cy - 2} textAnchor="middle" fill="#8b8e99" fontSize="10">{score == null ? '弃权' : score >= (threshold ?? 1) ? '超过冻结阈值' : '低于冻结阈值'}</text>
  </svg>;
}

export function Ticks({ values, total = 24 }: { values: ('hit' | 'on' | 'off')[]; total?: number }) {
  const padded = [...values.slice(-total)];
  while (padded.length < total) padded.unshift('off');
  return <div className="ticks" aria-hidden="true">{padded.map((value, index) => <i key={index} data-on={value !== 'off'} data-hit={value === 'hit'} style={{ height: value === 'off' ? '35%' : value === 'hit' ? '100%' : '65%' }}/>)}</div>;
}
