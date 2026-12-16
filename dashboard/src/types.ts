// Shapes of the /api/ui/ payloads (see defender_server/uiapi.py).

export type AgentState = 'online' | 'stale' | 'offline' | 'never' | 'revoked';

export type AgentSummary = {
  id: number;
  name: string;
  state: AgentState;
  mode: string;
  blocked_count: number | null;
  last_seen: number | null;
  version: string | null;
  check_worst: string | null;
  sites: number;
  revoked: boolean;
};

export type AttentionItem = {
  severity: 'bad' | 'warn';
  label: string;
  href: string;
  text: string;
};

export type Overview = {
  now: number;
  range: string;
  ranges: string[];
  tiles: {
    agents_online: number;
    agents_total: number;
    blocked_now: number;
    blocks: number;
    would_block: number;
    unblocks: number;
    circuit_breaker: number;
    apply_failed: number;
  };
  attention: AttentionItem[];
  timeline: {bucket: number; series: {start: number; auto: number; manual: number}[]};
  top_sites: {host: string; blocks: number; paths: number}[];
  top_paths: {host: string | null; path: string; blocks: number; hits: number | null; clients: number | null}[];
  agents: (AgentSummary & {blocks_in_range: number})[];
};

export type Token = {
  id: number;
  note: string | null;
  created_by: string | null;
  expires: number;
  uses_left: number;
};

export type AgentsPayload = {
  now: number;
  agents: AgentSummary[];
  tokens: Token[];
  token_ttls: string[];
  token_uses: number[];
};

export type EventRow = {
  id: number;
  ts: number;
  agent_id: number;
  agent?: string;
  event: string;
  label: string;
  observe: boolean;
  host: string | null;
  path: string | null;
  hits: number | null;
  clients: number | null;
  source: string | null;
  reason: string | null;
};

export type Block = {
  host: string | null;
  path: string | null;
  added: string | null;
  expires: string | null;
  expired: boolean;
  hits: string | null;
  clients: string | null;
  source: string;
  reason: string;
};

export type Command = {
  id: number;
  created: number;
  created_by: string | null;
  action: string;
  args: string[];
  state: string;
  exit_code: number | null;
  summary: string;
};

export type AgentDetail = AgentSummary & {
  now: number;
  hostname: string | null;
  last_ip: string | null;
  enrolled: number;
  status: {
    count: string | null;
    next_expiry: string | null;
    last_reload: string | null;
    reload_count: string;
    pending_reload: boolean;
    watch_heartbeat: string | null;
    drift: {only_in_state: number; only_in_file: number};
  };
  site_names: string[];
  check: {status: string | null; check: string; message: string}[];
  blocks: Block[];
  recent_events: EventRow[];
  commands: Command[];
  command_ttls: string[];
  config: {state: string; desired: number | null};
};

export type EventsPayload = {
  now: number;
  filter: Record<string, string>;
  total: number;
  page: number;
  page_size: number;
  pages: number;
  rows: EventRow[];
  options: {
    agents: {id: number; name: string}[];
    events: string[];
    would_block: boolean;
    sources: string[];
    ranges: string[];
  };
};

export type EventDetail = EventRow & {
  agent: string;
  received: number;
  duration: number | null;
  record: unknown;
};

export type VersionRow = {
  id: number;
  agent_id: number | null;
  agent: string | null;
  created: number;
  author: string | null;
  comment: string | null;
  removed: boolean;
};

export type ConfigAgentRow = {
  id: number;
  name: string;
  managed: boolean;
  source: 'override' | 'fleet' | null;
  desired: number | null;
  applied: number | string | null;
  applied_at: string | null;
  state: string;
  error: string | null;
  note: string | null;
};

export type FleetConfig = {
  version: number | null;
  text: string;
  agents: ConfigAgentRow[];
  history: VersionRow[];
};

export type AgentConfig = ConfigAgentRow & {
  revoked: boolean;
  has_override: boolean;
  text: string;
  local: {text: string; at: number | null} | null;
  history: VersionRow[];
};

export type VersionDetail = VersionRow & {
  text: string | null;
  previous: {id: number; diff: string} | null;
};

export type FleetPayload = {
  now: number;
  receivers: {id: number; name: string; mode: string}[];
  blocks: {
    id: number;
    ip: string;
    origin_agent: number | null;
    origin_name: string | null;
    source: string | null;
    reason: string | null;
    created: number;
    expires: number | null;
    cancelled_by: string | null;
    state: 'active' | 'expired' | 'cancelled';
  }[];
};

export type AuditPayload = {
  total: number;
  page: number;
  page_size: number;
  pages: number;
  filter: {user: string; action: string};
  actions: string[];
  rows: {id: number; ts: number; username: string | null; action: string; target: string | null; detail: string | null; ip: string | null}[];
};
