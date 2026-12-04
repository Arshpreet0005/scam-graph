import { Handle, Position } from '@xyflow/react'
import type { NodeProps, Node } from '@xyflow/react'
import { memo } from 'react'
import { TYPE_META } from './types'
import type { GNode } from './types'

export type EntityData = { g: GNode; inOp: boolean; dim: boolean; isSeed: boolean; fresh: boolean }
export type EntityFlowNode = Node<EntityData, 'entity'>

function label(g: GNode) {
  let v = g.value
  if (g.type === 'url') v = v.replace(/^https?:\/\//, '')
  if (g.type === 'operation') v = String(g.attrs.label ?? v)
  return v.length > 30 ? v.slice(0, 28) + '…' : v
}

function EntityNodeImpl({ data, selected }: NodeProps<EntityFlowNode>) {
  const { g, inOp, dim, isSeed, fresh } = data
  const meta = TYPE_META[g.type]
  const big = g.type === 'domain' || g.type === 'operation'
  const risk = g.risk
  const cls = ['ent', big ? 'big' : '', inOp ? 'op' : '', dim ? 'dim' : '', selected ? 'sel' : '',
    fresh ? 'fresh' : '', g.actionable ? 'act' : '', g.type === 'operation' ? 'opnode' : ''].join(' ')
  return (
    <div className={cls} style={{ ['--c' as string]: meta.color }}>
      <Handle type="target" position={Position.Top} className="h" />
      <div className="bubble">
        <span className="ico">{meta.icon}</span>
        {risk > 0 && <span className={`risk ${risk >= 30 ? 'hi' : ''}`}>{risk}</span>}
        {isSeed && <span className="seed">REPORTED</span>}
      </div>
      <div className="lbl">
        <div className="t">{meta.label}</div>
        <div className="v">{label(g)}</div>
      </div>
      <Handle type="source" position={Position.Bottom} className="h" />
    </div>
  )
}

export const EntityNode = memo(EntityNodeImpl)
