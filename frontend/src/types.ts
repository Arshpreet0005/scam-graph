export type NodeType =
  | 'url' | 'domain' | 'ip' | 'asn' | 'registrar' | 'nameserver' | 'email' | 'phone'
  | 'upi' | 'telegram' | 'whatsapp' | 'crypto' | 'bank_account' | 'analytics_id'
  | 'favicon_hash' | 'brand' | 'certificate' | 'operation'

export interface Signal { code: string; weight: number; detail: string }
export interface Evidence { source: string; captured_at: number; sha256: string; summary: string }

export interface GNode {
  id: string
  type: NodeType
  value: string
  depth: number
  attrs: Record<string, unknown>
  signals: Signal[]
  evidence: Evidence[]
  risk: number
  actionable: string | null
}

export interface GEdge { id: string; source: string; target: string; relation: string; via: string; confidence: number }

export interface Target {
  id: string; type: NodeType; value: string; action: string; seen_on: string[]
  registrar?: string; abuse?: string; isp?: string; country?: string
}

export interface Report {
  id: string; seed: string; mode: string; seed_domain: string | null
  score: number; verdict: string
  operation: {
    id: string | null; domains: string[]
    shared_fingerprints: { type: string; value: string; why: string }[]
    domain_scores: Record<string, number>
  }
  impersonated_brands: string[]
  targets: Target[]
  top_signals: (Signal & { node: string })[]
  stats: { nodes: number; edges: number; evidence_items: number; elapsed_s: number }
}

export interface LogLine { t: number; kind: string; text: string; tone?: 'bad' | 'info' | 'good' }

export const TYPE_META: Record<NodeType, { label: string; icon: string; color: string }> = {
  url: { label: 'URL', icon: '🔗', color: '#8b9bb4' },
  domain: { label: 'Domain', icon: '🌐', color: '#4da3ff' },
  ip: { label: 'Server IP', icon: '🖥️', color: '#9b8cff' },
  asn: { label: 'Network', icon: '🛰️', color: '#7c6fd6' },
  registrar: { label: 'Registrar', icon: '🏷️', color: '#6b7a90' },
  nameserver: { label: 'Nameserver', icon: '🧭', color: '#5c6b80' },
  email: { label: 'Email', icon: '✉️', color: '#36c2b4' },
  phone: { label: 'Phone', icon: '📞', color: '#ffb020' },
  whatsapp: { label: 'WhatsApp', icon: '💬', color: '#25d366' },
  telegram: { label: 'Telegram', icon: '✈️', color: '#2aabee' },
  upi: { label: 'UPI ID', icon: '₹', color: '#ff4d4f' },
  bank_account: { label: 'Bank a/c', icon: '🏦', color: '#ff4d4f' },
  crypto: { label: 'Crypto', icon: '🪙', color: '#ff7a45' },
  analytics_id: { label: 'Tracking ID', icon: '📈', color: '#f759ab' },
  favicon_hash: { label: 'Kit favicon', icon: '🧬', color: '#d48cff' },
  brand: { label: 'Faked brand', icon: '🎭', color: '#ffd666' },
  certificate: { label: 'Certificate', icon: '📜', color: '#8b9bb4' },
  operation: { label: 'Operation', icon: '🎯', color: '#ff4d4f' },
}
