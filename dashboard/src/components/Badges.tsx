import {Badge} from '@astryxdesign/core/Badge';
import {HStack} from '@astryxdesign/core/HStack';
import {StatusDot} from '@astryxdesign/core/StatusDot';
import {Text} from '@astryxdesign/core/Text';

type Variant = 'success' | 'warning' | 'error' | 'neutral' | 'accent';

const AGENT: Record<string, Variant> = {online: 'success', stale: 'warning', offline: 'error', never: 'neutral', revoked: 'neutral'};
const CONFIG: Record<string, Variant> = {applied: 'success', pending: 'warning', failed: 'error', unmanaged: 'neutral', 'no config': 'neutral'};
const COMMAND: Record<string, Variant> = {queued: 'neutral', sent: 'warning', done: 'success', failed: 'error', expired: 'neutral'};
const FLEET: Record<string, Variant> = {active: 'warning', expired: 'neutral', cancelled: 'neutral'};

function Dot({label, variant}: {label: string; variant: Variant}) {
  return (
    <HStack gap={1.5} align="center">
      <StatusDot variant={variant} label={label} />
      <Text>{label}</Text>
    </HStack>
  );
}

export const AgentState = ({state}: {state: string}) => <Dot label={state} variant={AGENT[state] ?? 'neutral'} />;
export const ConfigState = ({state}: {state: string}) => <Dot label={state} variant={CONFIG[state] ?? 'neutral'} />;
export const CommandState = ({state}: {state: string}) => <Dot label={state} variant={COMMAND[state] ?? 'neutral'} />;
export const FleetState = ({state}: {state: string}) => <Dot label={state} variant={FLEET[state] ?? 'neutral'} />;

/** A health-check result: OK / WARN / FAIL. */
export function CheckBadge({worst}: {worst: string | null}) {
  if (!worst) return <Text color="secondary">–</Text>;
  const variant = worst === 'ok' ? 'success' : worst === 'warn' ? 'warning' : 'error';
  return <Badge label={worst.toUpperCase()} variant={variant} />;
}

export function Severity({severity}: {severity: 'bad' | 'warn'}) {
  return <Badge label={severity === 'bad' ? 'BAD' : 'WARN'} variant={severity === 'bad' ? 'error' : 'warning'} />;
}
