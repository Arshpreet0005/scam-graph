import { Background, BackgroundVariant, Controls, MarkerType, MiniMap, ReactFlow, ReactFlowProvider, useReactFlow } from '@xyflow/react'
import type { Edge } from '@xyflow/react'
import '@xyflow/react/dist/style.css'
import { useEffect, useMemo, useRef, useState } from 'react'
import { EntityNode } from './EntityNode'
import type { EntityFlowNode } from './EntityNode'
import { layout } from './layout'
import { TYPE_META } from './types'
import type { GNode, NodeType, Report } from './types'
import { STATIC, useInvestigation } from './useInvestigation'

const nodeTypes = { entity: EntityNode }
const DEMO = ['https://bit.ly/sbi-kyc-24', 'https://hdfc-reward-points.top/', 'https://pmkisan-refund-status.xyz/']
const MONEY = new Set(['collects_payment_via'])

function domainOf(n: GNode): string | null {
  if (n.type === 'domain') return n.value
  if (n.type === 'url') {
    try {
      const h = new URL(n.value).hostname.split('.')
      return h.slice(-2).join('.')
    } catch { return null }
  }
  return null
}

function Graph({ inv, focusOp, hidden, selected, setSelected }: {
  inv: ReturnType<typeof useInvestigation>; focusOp: boolean; hidden: Set<NodeType>
  selected: string | null; setSelected: (id: string | null) => void
}) {
  const pos = useRef(new Map<string, { x: number; y: number }>())
  const born = useRef(new Map<string, number>())
  const rf = useReactFlow()
  const [, force] = useState(0)

  const opDomains = useMemo(() => new Set(inv.report?.operation.domains ?? []), [inv.report])
  const gnodes = useMemo(() => [...inv.nodes.values()].filter(n => !hidden.has(n.type)), [inv.nodes, hidden])
  const gedges = useMemo(() => {
    const ok = new Set(gnodes.map(n => n.id))
    return [...inv.edges.values()].filter(e => ok.has(e.source) && ok.has(e.target))
  }, [inv.edges, gnodes])

  // Layout only when the node set changes.
  const key = gnodes.length + ':' + gedges.length
  const positions = useMemo(() => {
    pos.current = layout(gnodes, gedges, pos.current)
    const now = performance.now()
    gnodes.forEach(n => { if (!born.current.has(n.id)) born.current.set(n.id, now) })
    return pos.current
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key])

  useEffect(() => { const t = setTimeout(() => force(x => x + 1), 1300); return () => clearTimeout(t) }, [key])
  useEffect(() => {
    const t = setTimeout(() => {
      if (inv.status === 'done' || gnodes.length < 30) rf.fitView({ padding: 0.18, duration: 500 })
    }, 80)
    return () => clearTimeout(t)
  }, [key, inv.status, rf, gnodes.length])
  // Clicking an entity in the side panel flies the camera to it.
  useEffect(() => {
    const p = selected ? pos.current.get(selected) : null
    if (p) rf.setCenter(p.x + 60, p.y + 30, { zoom: Math.max(rf.getZoom(), 0.9), duration: 500 })
  }, [selected, rf])

  const inOp = (n: GNode) => {
    if (n.type === 'operation') return true
    const d = domainOf(n)
    if (d && opDomains.has(d)) return true
    return false
  }
  const opLinked = useMemo(() => {
    const s = new Set<string>()
    if (!inv.report) return s
    inv.report.targets.forEach(t => s.add(t.id))
    inv.report.operation.shared_fingerprints.forEach(f => s.add(`${f.type}:${f.value}`))
    const ops = new Set(inv.report.operation.domains.map(d => 'domain:' + d))
    inv.edges.forEach(e => {
      if (ops.has(e.source) && inv.nodes.get(e.target)?.type === 'brand') s.add(e.target)
    })
    return s
  }, [inv.report, inv.edges, inv.nodes])

  const neighbourhood = useMemo(() => {
    if (!selected) return null
    const s = new Set([selected])
    gedges.forEach(e => { if (e.source === selected) s.add(e.target); if (e.target === selected) s.add(e.source) })
    return s
  }, [selected, gedges])

  const now = performance.now()
  const nodes: EntityFlowNode[] = gnodes.map(n => {
    const op = inOp(n) || opLinked.has(n.id)
    const dim = (focusOp && !!inv.report && !op) || (!!neighbourhood && !neighbourhood.has(n.id))
    return {
      id: n.id, type: 'entity', position: positions.get(n.id) ?? { x: 0, y: 0 },
      data: { g: n, inOp: !!inv.report && op, dim, isSeed: !!n.attrs.seed, fresh: now - (born.current.get(n.id) ?? 0) < 1200 },
      selected: n.id === selected,
    }
  })
  const edges: Edge[] = gedges.map(e => {
    const money = MONEY.has(e.relation)
    const hl = neighbourhood && (e.source === selected || e.target === selected)
    const faded = !!neighbourhood && !hl
    const stroke = money ? '#ff4d4f' : e.relation === 'part_of' ? '#ff4d4f88' : e.confidence < 0.6 ? '#3a4458' : '#56627a'
    return {
      id: e.id, source: e.source, target: e.target, type: 'straight', animated: money,
      label: hl ? e.relation.replace(/_/g, ' ') : undefined,
      labelStyle: { fill: '#e6e9ef', fontSize: 10 }, labelBgStyle: { fill: '#0b0f17' },
      style: { stroke, strokeWidth: money || hl ? 2 : 1.2, opacity: faded ? 0.12 : 1, strokeDasharray: e.relation === 'part_of' ? '6 4' : undefined },
      markerEnd: { type: MarkerType.ArrowClosed, color: stroke, width: 14, height: 14 },
    }
  })

  return (
    <ReactFlow nodes={nodes} edges={edges} nodeTypes={nodeTypes} minZoom={0.1} maxZoom={2.5}
      onNodeClick={(_, n) => setSelected(n.id)} onPaneClick={() => setSelected(null)}
      onNodeDragStop={(_, n) => { pos.current.set(n.id, n.position) }}
      proOptions={{ hideAttribution: true }} nodesConnectable={false}>
      <Background variant={BackgroundVariant.Dots} gap={22} size={1} color="#1f2633" />
      <MiniMap pannable zoomable nodeColor={(n) => TYPE_META[(n.data as { g: GNode }).g.type].color} maskColor="#0b0f17cc" style={{ background: '#111723' }} />
      <Controls showInteractive={false} />
    </ReactFlow>
  )
}

function Gauge({ score, verdict }: { score: number; verdict: string }) {
  const c = score >= 60 ? '#ff4d4f' : score >= 35 ? '#ffb020' : '#2ecc71'
  const r = 46, C = 2 * Math.PI * r, frac = 0.75
  return (
    <div className="gauge">
      <svg viewBox="0 0 120 110" width="150">
        <circle cx="60" cy="60" r={r} fill="none" stroke="#1f2633" strokeWidth="10" strokeDasharray={`${C * frac} ${C}`} transform="rotate(135 60 60)" strokeLinecap="round" />
        <circle cx="60" cy="60" r={r} fill="none" stroke={c} strokeWidth="10" strokeDasharray={`${C * frac * score / 100} ${C}`} transform="rotate(135 60 60)" strokeLinecap="round" style={{ transition: 'stroke-dasharray 1s ease' }} />
        <text x="60" y="64" textAnchor="middle" fontSize="28" fontWeight="700" fill="#e6e9ef">{score}</text>
        <text x="60" y="82" textAnchor="middle" fontSize="9" fill="#8b9bb4">RISK / 100</text>
      </svg>
      <div className="verdict" style={{ background: c }}>{verdict}</div>
    </div>
  )
}

function Overview({ r, id, selectNode, openCase }: { r: Report; id: string; selectNode: (id: string) => void; openCase: (() => void) | null }) {
  const money = r.targets.filter(t => ['upi', 'bank_account', 'crypto'].includes(t.type))
  const contacts = r.targets.filter(t => ['phone', 'whatsapp', 'telegram'].includes(t.type))
  return (
    <div className="ov">
      <Gauge score={r.score} verdict={r.verdict} />
      {r.impersonated_brands.length > 0 && (
        <div className="brands">Impersonating {r.impersonated_brands.map(b => <span key={b} className="chip y">{b.toUpperCase()}</span>)}</div>
      )}
      <div className="kpis">
        <div><b>{r.operation.domains.length}</b><span>linked sites</span></div>
        <div><b>{money.length}</b><span>money sinks</span></div>
        <div><b>{contacts.length}</b><span>contact handles</span></div>
        <div><b>{r.stats.evidence_items}</b><span>evidence items</span></div>
      </div>
      <div className="actions">
        {openCase ? <button className="btn primary" onClick={openCase}>📄 Open police case file</button>
          : <a className="btn primary" href={`/api/investigations/${id}/case`} target="_blank" rel="noreferrer">📄 Open police case file</a>}
        {STATIC ? <div className="note">Evidence bundle (.zip with SHA-256 manifest) and Live mode are available when you run the app locally.</div>
          : <a className="btn" href={`/api/investigations/${id}/bundle.zip`}>🗂 Evidence bundle (.zip, SHA-256)</a>}
      </div>
      <h4>💸 Freeze first — money trail</h4>
      {money.map(t => (
        <div key={t.id} className="row click" onClick={() => selectNode(t.id)}>
          <span className="mono">{TYPE_META[t.type].icon} {t.value}</span><small>{t.seen_on.join(', ')}</small>
        </div>
      ))}
      <h4>📞 Block — contact channels</h4>
      {contacts.map(t => (
        <div key={t.id} className="row click" onClick={() => selectNode(t.id)}>
          <span className="mono">{TYPE_META[t.type].icon} {t.value}</span><small>{t.seen_on.join(', ')}</small>
        </div>
      ))}
      <h4>🎯 The operation ({r.operation.id})</h4>
      {r.operation.domains.map(d => (
        <div key={d} className="row click" onClick={() => selectNode('domain:' + d)}>
          <span className="mono">{d}{d === r.seed_domain && <em> · reported</em>}</span>
          <span className={`score s${Math.floor((r.operation.domain_scores[d] ?? 0) / 34)}`}>{r.operation.domain_scores[d]}</span>
        </div>
      ))}
      <h4>🧬 Why we say it's one operator</h4>
      {r.operation.shared_fingerprints.map(f => (
        <div key={f.type + f.value} className="row"><span className="mono">{f.value}</span><small>{f.why}</small></div>
      ))}
    </div>
  )
}

function Inspector({ n, inv, selectNode }: { n: GNode; inv: ReturnType<typeof useInvestigation>; selectNode: (id: string) => void }) {
  const meta = TYPE_META[n.type]
  const nbrs = [...inv.edges.values()].filter(e => e.source === n.id || e.target === n.id)
  const attrs = Object.entries(n.attrs).filter(([k, v]) => v !== null && v !== undefined && k !== 'seed' && v !== '')
  return (
    <div className="insp">
      <div className="ihead" style={{ borderColor: meta.color }}>
        <span className="big-ico" style={{ background: meta.color + '22', color: meta.color }}>{meta.icon}</span>
        <div><div className="muted">{meta.label}{n.risk > 0 && <> · risk {n.risk}</>}</div><div className="mono strong">{n.value}</div></div>
      </div>
      {n.actionable && <div className="act-box">⚖️ <b>Actionable:</b> {n.actionable}</div>}
      {n.signals.length > 0 && <><h4>Risk signals</h4>{n.signals.map(s => (
        <div key={s.code} className="sig"><span className="w">+{s.weight}</span><div><b>{s.code}</b><div>{s.detail}</div></div></div>))}</>}
      {attrs.length > 0 && <><h4>Attributes</h4><table className="kv"><tbody>{attrs.map(([k, v]) => (
        <tr key={k}><td>{k}</td><td className="mono">{Array.isArray(v) ? v.join(', ') : typeof v === 'object' ? JSON.stringify(v) : String(v)}</td></tr>))}</tbody></table></>}
      {n.evidence.length > 0 && <><h4>Evidence (chain of custody)</h4>{n.evidence.map(e => (
        <div key={e.sha256} className="ev"><div>{e.summary}</div><small>{e.source} · {new Date(e.captured_at * 1000).toLocaleString()}</small><div className="mono hash">sha256 {e.sha256}</div></div>))}</>}
      <h4>Connections ({nbrs.length})</h4>
      {nbrs.map(e => {
        const other = inv.nodes.get(e.source === n.id ? e.target : e.source)
        if (!other) return null
        return (
          <div key={e.id} className="row click" onClick={() => selectNode(other.id)}>
            <span className="mono">{TYPE_META[other.type].icon} {other.value.replace(/^https?:\/\//, '').slice(0, 38)}</span>
            <small>{e.source === n.id ? '→' : '←'} {e.relation.replace(/_/g, ' ')}</small>
          </div>
        )
      })}
    </div>
  )
}

function Shell() {
  const inv = useInvestigation()
  const [url, setUrl] = useState(DEMO[0])
  const [mode, setMode] = useState<'demo' | 'live'>('demo')
  const [tab, setTab] = useState<'overview' | 'node' | 'log'>('log')
  const [selected, setSelected] = useState<string | null>(null)
  const [focusOp, setFocusOp] = useState(false)
  const [hidden, setHidden] = useState<Set<NodeType>>(new Set(['nameserver', 'asn', 'registrar']))
  const [showCase, setShowCase] = useState(false)

  useEffect(() => { if (inv.status === 'done') setTab('overview') }, [inv.status])
  const selectNode = (id: string | null) => { setSelected(id); if (id) setTab('node') }
  const sel = selected ? inv.nodes.get(selected) : null
  const counts = useMemo(() => {
    const c = new Map<NodeType, number>()
    inv.nodes.forEach(n => c.set(n.type, (c.get(n.type) ?? 0) + 1))
    return c
  }, [inv.nodes])

  const go = () => { setSelected(null); setFocusOp(false); setTab('log'); inv.start(url, mode, 2.5) }

  return (
    <div className="app">
      <header>
        <div className="brand"><span className="logo">◉</span> Scam<b>Graph</b><small>one link → the whole operation</small></div>
        <form className="search" onSubmit={e => { e.preventDefault(); go() }}>
          <input value={url} onChange={e => setUrl(e.target.value)} placeholder="Paste a scam link (SMS / WhatsApp / email)…" spellCheck={false} />
          {!STATIC && <div className="seg">
            <button type="button" className={mode === 'demo' ? 'on' : ''} onClick={() => setMode('demo')}>Demo</button>
            <button type="button" className={mode === 'live' ? 'on' : ''} onClick={() => setMode('live')}>Live</button>
          </div>}
          <button className="go" disabled={inv.status === 'running'}>{inv.status === 'running' ? 'Investigating…' : 'Investigate'}</button>
        </form>
        {mode === 'demo' && <div className="seeds">{DEMO.map(d => <button key={d} onClick={() => setUrl(d)}>{d.replace('https://', '')}</button>)}</div>}
      </header>

      <main>
        <section className="canvas">
          {inv.status === 'idle' ? (
            <div className="empty">
              <h1>Paste one scam link.<br />Get the whole operation — and a case file police can act on.</h1>
              <p>Follows redirects, captures evidence with SHA-256 hashes, pivots on shared UPI IDs, phone numbers, tracking codes, servers and phishing-kit fingerprints, then clusters everything one operator controls.</p>
              <button className="go" onClick={go}>▶ Run demo investigation</button>
            </div>
          ) : (
            <Graph inv={inv} focusOp={focusOp} hidden={hidden} selected={selected} setSelected={selectNode} />
          )}
          {inv.status !== 'idle' && (
            <div className="legend">
              {(Object.keys(TYPE_META) as NodeType[]).filter(t => counts.get(t)).map(t => (
                <button key={t} className={hidden.has(t) ? 'off' : ''} onClick={() => setHidden(h => { const s = new Set(h); s.has(t) ? s.delete(t) : s.add(t); return s })}>
                  <i style={{ background: TYPE_META[t].color }} />{TYPE_META[t].label} <small>{counts.get(t)}</small>
                </button>
              ))}
              {inv.report && <button className={`focus ${focusOp ? 'on' : ''}`} onClick={() => setFocusOp(f => !f)}>🎯 Focus operation</button>}
            </div>
          )}
          {inv.status === 'running' && <div className="ticker"><span className="pulse" />{inv.active || 'starting…'}</div>}
        </section>

        <aside>
          <nav>
            <button className={tab === 'overview' ? 'on' : ''} disabled={!inv.report} onClick={() => setTab('overview')}>Case</button>
            <button className={tab === 'node' ? 'on' : ''} disabled={!sel} onClick={() => setTab('node')}>Entity</button>
            <button className={tab === 'log' ? 'on' : ''} onClick={() => setTab('log')}>Live log</button>
          </nav>
          <div className="pane">
            {tab === 'overview' && inv.report && inv.id && <Overview r={inv.report} id={inv.id} selectNode={selectNode} openCase={inv.caseHtml ? () => setShowCase(true) : null} />}
            {tab === 'node' && sel && <Inspector n={sel} inv={inv} selectNode={selectNode} />}
            {tab === 'log' && (
              <div className="log">
                {inv.log.length === 0 && <div className="muted">Events stream here as the investigation runs.</div>}
                {inv.log.map((l, i) => <div key={i} className={`ll ${l.tone ?? ''}`}>{l.text}</div>)}
              </div>
            )}
          </div>
        </aside>
      </main>

      {showCase && inv.caseHtml && (
        <div className="modal" onClick={() => setShowCase(false)}>
          <div className="sheet" onClick={e => e.stopPropagation()}>
            <div className="sheet-bar"><b>Police case file</b><button onClick={() => setShowCase(false)}>Close ✕</button></div>
            <iframe title="Case file" srcDoc={inv.caseHtml} />
          </div>
        </div>
      )}
      <footer>
        <span>{inv.nodes.size} entities · {inv.edges.size} links · {inv.elapsed.toFixed(1)}s</span>
        <span>{STATIC ? 'Hosted demo: replays a recorded run of the engine on a fictional scam network' : mode === 'demo' ? 'DEMO: fictional recorded network (works offline)' : 'LIVE: real lookups — DNS, RDAP, CT logs, reverse-IP'}</span>
      </footer>
    </div>
  )
}

export default function App() {
  return <ReactFlowProvider><Shell /></ReactFlowProvider>
}
