import { forceCenter, forceCollide, forceLink, forceManyBody, forceSimulation, forceX, forceY } from 'd3-force'
import type { SimulationLinkDatum, SimulationNodeDatum } from 'd3-force'
import type { GEdge, GNode } from './types'

type P = { x: number; y: number }
interface SNode extends SimulationNodeDatum { id: string; type: string }

const LINK_LEN: Record<string, number> = {
  redirects_to: 150, hosted_on: 120, resolves_to: 140, part_of: 220, collects_payment_via: 110,
  lists_contact: 110, impersonates: 100, announced_by: 90, registered_with: 90, uses_ns: 80,
}

/**
 * Incremental force layout: existing nodes keep their positions (so the graph grows
 * instead of jumping); new nodes are seeded next to an already-placed neighbour.
 */
export function layout(nodes: GNode[], edges: GEdge[], prev: Map<string, P>): Map<string, P> {
  const adj = new Map<string, string[]>()
  for (const e of edges) {
    adj.set(e.source, [...(adj.get(e.source) ?? []), e.target])
    adj.set(e.target, [...(adj.get(e.target) ?? []), e.source])
  }
  const fresh = nodes.filter(n => !prev.has(n.id)).length
  const sn: SNode[] = nodes.map(n => {
    const p = prev.get(n.id)
    if (p) return { id: n.id, type: n.type, x: p.x, y: p.y }
    const anchor = (adj.get(n.id) ?? []).map(a => prev.get(a)).find(Boolean)
    const a = Math.random() * Math.PI * 2
    const base = anchor ?? { x: 0, y: 0 }
    return { id: n.id, type: n.type, x: base.x + Math.cos(a) * 90, y: base.y + Math.sin(a) * 90 }
  })
  const ids = new Set(sn.map(n => n.id))
  const links: SimulationLinkDatum<SNode>[] & { rel?: string }[] = edges
    .filter(e => ids.has(e.source) && ids.has(e.target))
    .map(e => ({ source: e.source, target: e.target, rel: e.relation }))

  const sim = forceSimulation(sn)
    .force('link', forceLink<SNode, SimulationLinkDatum<SNode> & { rel?: string }>(links)
      .id(d => d.id).distance(l => LINK_LEN[l.rel ?? ''] ?? 120).strength(0.6))
    .force('charge', forceManyBody<SNode>().strength(d => (d.type === 'domain' || d.type === 'operation' ? -900 : -380)))
    .force('collide', forceCollide<SNode>(58))
    .force('x', forceX(0).strength(0.02))
    .force('y', forceY(0).strength(0.02))
    .force('center', forceCenter(0, 0))
    .stop()

  // Few ticks for small increments keeps motion calm; full settle on first big batch.
  sim.alpha(fresh > 20 || prev.size === 0 ? 1 : 0.35)
  const ticks = prev.size === 0 ? 300 : fresh > 0 ? 90 : 0
  for (let i = 0; i < ticks; i++) sim.tick()

  return new Map(sn.map(n => [n.id, { x: n.x ?? 0, y: n.y ?? 0 }]))
}
