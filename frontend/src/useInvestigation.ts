import { useCallback, useRef, useState } from 'react'
import type { GEdge, GNode, LogLine, Report } from './types'


type Status = 'idle' | 'running' | 'done' | 'error'

const short = (id: string) => id.split(':').slice(1).join(':')
export const STATIC = import.meta.env.VITE_STATIC === '1'
type Recorded = { id: string; events: any[]; snapshot: { graph: { nodes: GNode[]; edges: GEdge[] }; report: Report }; case: string }

/** Streams an investigation over SSE and keeps an incrementally-built graph. */
export function useInvestigation() {
  const [nodes, setNodes] = useState<Map<string, GNode>>(new Map())
  const [edges, setEdges] = useState<Map<string, GEdge>>(new Map())
  const [report, setReport] = useState<Report | null>(null)
  const [log, setLog] = useState<LogLine[]>([])
  const [status, setStatus] = useState<Status>('idle')
  const [id, setId] = useState<string | null>(null)
  const [active, setActive] = useState<string>('')
  const [elapsed, setElapsed] = useState(0)
  const esRef = useRef<EventSource | null>(null)
  const timers = useRef<number[]>([])
  const [caseHtml, setCaseHtml] = useState<string | null>(null)

  // Batch SSE bursts into one render per animation frame.
  type Sig = { node_id: string; code: string; weight: number; detail: string }
  const pending = useRef<{ n: GNode[]; e: GEdge[]; l: LogLine[]; s: Sig[] }>({ n: [], e: [], l: [], s: [] })
  const raf = useRef<number | null>(null)
  const flush = useCallback(() => {
    raf.current = null
    const { n, e, l, s } = pending.current
    pending.current = { n: [], e: [], l: [], s: [] }
    if (n.length || s.length) setNodes(prev => {
      const m = new Map(prev)
      n.forEach(x => {
        const old = m.get(x.id)
        m.set(x.id, old ? { ...old, ...x, signals: old.signals.length > x.signals.length ? old.signals : x.signals } : x)
      })
      s.forEach(d => {
        const node = m.get(d.node_id)
        if (node && !node.signals.some(z => z.code === d.code)) {
          const signals = [...node.signals, { code: d.code, weight: d.weight, detail: d.detail }]
          m.set(node.id, { ...node, signals, risk: signals.reduce((a, z) => a + z.weight, 0) })
        }
      })
      return m
    })
    if (e.length) setEdges(prev => { const m = new Map(prev); e.forEach(x => m.set(x.id, x)); return m })
    if (l.length) setLog(prev => [...l.reverse(), ...prev].slice(0, 400))
  }, [])
  const queue = useCallback((k: 'n' | 'e' | 'l' | 's', v: GNode | GEdge | LogLine | Sig) => {
    (pending.current[k] as unknown[]).push(v)
    if (raf.current == null) raf.current = requestAnimationFrame(flush)
  }, [flush])

  const start = useCallback(async (url: string, mode: 'demo' | 'live', speed = 1) => {
    esRef.current?.close()
    setNodes(new Map()); setEdges(new Map()); setReport(null); setLog([]); setActive(''); setElapsed(0)
    setStatus('running')
    timers.current.forEach(clearTimeout); timers.current = []
    setCaseHtml(null)
    let id: string
    let rec: Recorded | null = null
    if (STATIC) {
      // Hosted build: replay a recorded investigation of the same engine, in real time.
      const data = (await import('./replay.json')).default as unknown as Record<string, Recorded>
      rec = data[url.trim()] ?? data[Object.keys(data)[0]]
      id = rec.id
    } else {
      const res = await fetch('/api/investigations', {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ url, mode, speed }),
      })
      if (!res.ok) { setStatus('error'); return }
      id = (await res.json()).id
    }
    setId(id)
    const t0 = performance.now()
    const handlers: Record<string, (d: any) => void> = {
      node: d => {
        queue('n', d.node)
        queue('l', { t: d.t, kind: 'node', text: `Found ${d.node.type.replace('_', ' ')} ${d.node.value}` })
      },
      node_update: d => queue('n', d.node),
      edge: d => queue('e', d.edge),
      signal: d => {
        queue('s', d)
        queue('l', { t: d.t, kind: 'signal', text: `⚠ ${short(d.node_id)}: ${d.detail}`, tone: 'bad' })
      },
      enrich: d => { setActive(`${d.enricher} → ${short(d.node_id)}`); setElapsed((performance.now() - t0) / 1000) },
      layer: d => queue('l', { t: d.t, kind: 'layer', text: `── Expanding layer ${d.depth} (${d.size} entities)`, tone: 'info' }),
      report: d => setReport(d.report),
      done: async d => {
        setReport(d.report); setStatus('done'); setActive(''); setElapsed(d.elapsed)
        queue('l', { t: d.t, kind: 'done', text: `✔ Investigation complete — ${d.report.verdict} (${d.report.score}/100)`, tone: 'good' })
        esRef.current?.close()
        // Reconcile with the authoritative snapshot (operation node, final attrs, evidence).
        const snap = rec ? rec.snapshot : await fetch(`/api/investigations/${id}`).then(r => r.json())
        setNodes(new Map(snap.graph.nodes.map((n: GNode) => [n.id, n])))
        setEdges(new Map(snap.graph.edges.map((e: GEdge) => [e.id, e])))
        if (rec) setCaseHtml(rec.case)
      },
    }
    if (rec) {
      const scale = speed > 0 ? 1 : 0
      for (const ev of rec.events) {
        const h = handlers[ev.kind]
        if (h) timers.current.push(window.setTimeout(() => h(ev), ev.t * 1000 * scale))
      }
      return
    }
    const es = new EventSource(`/api/investigations/${id}/stream`)
    esRef.current = es
    for (const [kind, fn] of Object.entries(handlers))
      es.addEventListener(kind, (ev) => fn(JSON.parse((ev as MessageEvent).data)))
  }, [queue])

  return { nodes, edges, report, log, status, id, active, elapsed, start, caseHtml }
}
