import { engines } from '@/lib/api';

export type MapEngine = { id: string; state: 'hit' | 'clear' | 'abstain'; caption: string };
export type MapSource = { engine: string; label: string; count?: number };

const W = 660, H = 380, CX = W / 2, CY = H / 2, RX = 160, RY = 118;
const angle = (index: number) => (-90 + index * 72) * Math.PI / 180;
const clip = (text: string, max = 18) => text.length > max ? text.slice(0, max - 1) + '…' : text;

// Dot sphere in the background: brighter towards the upper-left like a lit globe.
const SPHERE = (() => {
  const dots: { x: number; y: number; o: number }[] = [];
  const radius = 150;
  for (let y = -radius; y <= radius; y += 11) for (let x = -radius; x <= radius; x += 11) {
    const d = Math.hypot(x, y);
    if (d > radius) continue;
    const z = Math.sqrt(radius * radius - d * d) / radius;
    dots.push({ x: CX + x, y: CY + y, o: 0.12 + 0.55 * z * (0.6 + 0.4 * (-(x + y) / (2 * radius) + 0.5)) });
  }
  return dots;
})();

/**
 * Where a verdict came from: the sample sits in the core, each engine on the ring,
 * and the concrete evidence (rule, signature, reference hash, model) branches off the engine that fired.
 */
export function SourceMap({ nodes, sources, coreLabel, coreValue }: { nodes: MapEngine[]; sources: MapSource[]; coreLabel: string; coreValue: string }) {
  return <div className="source-map">
    <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label={`检测来源图：${nodes.filter(node => node.state === 'hit').map(node => engines.find(e => e.id === node.id)?.name).join('、') || '没有引擎'}产生风险信号`}>
      <defs>
        <radialGradient id="coreGradient"><stop offset="0%" stopColor="#b4a6ff"/><stop offset="60%" stopColor="#5b4bc4"/><stop offset="100%" stopColor="#241d4f"/></radialGradient>
        <linearGradient id="hitGradient" x1="0" x2="1"><stop offset="0%" stopColor="#8f7cf8"/><stop offset="100%" stopColor="#c9a36a"/></linearGradient>
      </defs>
      {SPHERE.map((dot, index) => <circle key={index} className="bg-dot" cx={dot.x} cy={dot.y} r={1.3} opacity={dot.o}/>)}
      {engines.map((engine, index) => {
        const node = nodes.find(item => item.id === engine.id) ?? { id: engine.id, state: 'abstain' as const, caption: '未返回' };
        const a = angle(index), x = CX + RX * Math.cos(a), y = CY + RY * Math.sin(a);
        const own = sources.filter(source => source.engine === engine.id).slice(0, 3);
        const extra = sources.filter(source => source.engine === engine.id).length - own.length;
        const right = Math.cos(a) >= -0.01;
        return <g key={engine.id}>
          <path className="link" data-hit={node.state === 'hit'} d={`M${CX},${CY} Q${(CX + x) / 2 + 30 * Math.sin(a)},${(CY + y) / 2 - 30 * Math.cos(a)} ${x},${y}`}/>
          {own.map((source, i) => {
            const spread = (i - (own.length - 1) / 2) * 0.42;
            const sx = CX + (RX + 78) * Math.cos(a + spread), sy = CY + (RY + 50) * Math.sin(a + spread);
            const clampedY = Math.max(10, Math.min(H - 8, sy));
            return <g key={i} className="sat">
              <path className="link-sat" d={`M${x},${y} L${sx},${clampedY}`}/>
              <circle cx={sx} cy={clampedY} r={3}/>
              <text x={sx + (right ? 7 : -7)} y={clampedY + 3.5} textAnchor={right ? 'start' : 'end'}>{clip(source.label)}{source.count && source.count > 1 ? ` ×${source.count}` : ''}</text>
              <title>{source.label}</title>
            </g>;
          })}
          {extra > 0 && <text className="sat" x={x} y={y + 34} textAnchor="middle" fill="#d8c3a0" fontSize="10">+{extra} 条</text>}
          <g className="node" data-hit={node.state === 'hit'} data-state={node.state}>
            <circle cx={x} cy={y} r={20}/>
            <text x={x} y={y + 4} textAnchor="middle" style={{ fontFamily: 'var(--mono)', fontSize: 11 }}>{engine.short}</text>
            <text x={x} y={y + 34} textAnchor="middle">{engine.name}</text>
            <text className="sub" x={x} y={y + 47} textAnchor="middle">{node.caption}</text>
          </g>
        </g>;
      })}
      <circle className="pulse" cx={CX} cy={CY} r={36}/>
      <circle className="core-ring" cx={CX} cy={CY} r={44}/>
      <circle className="core" cx={CX} cy={CY} r={30}/>
      <text x={CX} y={CY + 2} textAnchor="middle" fill="white" fontSize={coreValue.length > 2 ? 12 : 16} fontWeight="600">{coreValue}</text>
      <text x={CX} y={CY + 16} textAnchor="middle" fill="#d9d3ff" fontSize="9">{coreLabel}</text>
    </svg>
    <div className="legend"><span><i style={{ background: 'var(--violet)' }}/>产生风险信号的引擎</span><span><i style={{ background: 'var(--amber)' }}/>具体证据来源</span><span><i style={{ border: '1px dashed var(--faint)' }}/>弃权（不计阴性）</span></div>
  </div>;
}
