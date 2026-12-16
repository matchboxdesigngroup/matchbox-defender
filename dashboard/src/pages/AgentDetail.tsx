import {useState} from 'react';
import {useNavigate, useParams} from 'react-router';
import {VStack} from '@astryxdesign/core/VStack';
import {HStack} from '@astryxdesign/core/HStack';
import {Card} from '@astryxdesign/core/Card';
import {Text} from '@astryxdesign/core/Text';
import {Link} from '@astryxdesign/core/Link';
import {Code} from '@astryxdesign/core/Code';
import {Table, pixel, proportional} from '@astryxdesign/core/Table';
import {EmptyState} from '@astryxdesign/core/EmptyState';
import {MetadataList, MetadataListItem} from '@astryxdesign/core/MetadataList';
import {TextInput} from '@astryxdesign/core/TextInput';
import {Selector} from '@astryxdesign/core/Selector';
import {Button} from '@astryxdesign/core/Button';
import {CheckboxInput} from '@astryxdesign/core/CheckboxInput';
import {useToast} from '@astryxdesign/core/Toast';
import {Page, PageSection} from '../components/Page';
import {AgentState, CheckBadge, CommandState, ConfigState} from '../components/Badges';
import {ConfirmButton} from '../components/Confirm';
import {EventsTable} from '../components/EventsTable';
import {api, ApiError} from '../api';
import {ago, utc} from '../format';
import {useApi} from '../useApi';
import type {AgentDetail, Block} from '../types';

export function AgentDetailPage() {
  const {id} = useParams();
  const {data, error, isLoading, reload} = useApi<AgentDetail>(`/agents/${id}`);
  const navigate = useNavigate();
  const showToast = useToast();

  async function act(path: string, body: unknown, done: string) {
    try {
      await api.post(`/agents/${id}${path}`, body);
      showToast({body: done});
      reload();
      return true;
    } catch (e) {
      showToast({body: e instanceof ApiError ? e.message : 'Request failed.', type: 'error'});
      return false;
    }
  }

  const actions = data && (
    <HStack gap={2}>
      {!data.revoked ? (
        <ConfirmButton
          label="Revoke agent key"
          title={`Revoke ${data.name}'s key?`}
          description="The agent can no longer sync or receive commands. Its history stays until you delete it."
          variant="destructive"
          onConfirm={() => act('/revoke', {}, 'Agent key revoked.')}
        />
      ) : (
        <ConfirmButton
          label="Delete agent and its events"
          title={`Delete ${data.name}?`}
          description="This deletes the agent, its events, commands and config overrides. It cannot be undone."
          variant="destructive"
          onConfirm={async () => {
            try {
              await api.post(`/agents/${id}/delete`);
              showToast({body: `${data.name} deleted.`});
              navigate('/agents');
            } catch (e) {
              showToast({body: e instanceof ApiError ? e.message : 'Request failed.', type: 'error'});
            }
          }}
        />
      )}
    </HStack>
  );

  return (
    <Page title={data?.name ?? 'Agent'} isLoading={isLoading} error={error} hasData={!!data} actions={actions}>
      {data && <AgentBody a={data} act={act} />}
    </Page>
  );
}

type Act = (path: string, body: unknown, done: string) => Promise<boolean>;

function AgentBody({a, act}: {a: AgentDetail; act: Act}) {
  const s = a.status;
  const drift = s.drift.only_in_state || s.drift.only_in_file;
  return (
    <VStack gap={8}>
      <Card>
        <MetadataList columns="multi">
          <MetadataListItem label="State">
            <AgentState state={a.state} />
          </MetadataListItem>
          <MetadataListItem label="Hostname">{a.hostname || '–'}</MetadataListItem>
          <MetadataListItem label="Last seen">
            {a.last_seen ? `${utc(a.last_seen)} (${ago(a.last_seen, a.now)})` : 'never'}
          </MetadataListItem>
          <MetadataListItem label="Last address">{a.last_ip || '–'}</MetadataListItem>
          <MetadataListItem label="Defender version">{a.version || '–'}</MetadataListItem>
          <MetadataListItem label="Mode">{a.mode}</MetadataListItem>
          <MetadataListItem label="Enrolled">{utc(a.enrolled)}</MetadataListItem>
          <MetadataListItem label="Paths blocked">{s.count ?? a.blocked_count ?? '–'}</MetadataListItem>
          <MetadataListItem label="Next expiry">{s.next_expiry ?? '–'}</MetadataListItem>
          <MetadataListItem label="Last nginx reload">{`${s.last_reload ?? 'never'} (${s.reload_count} total)`}</MetadataListItem>
          <MetadataListItem label="Pending reload">{s.pending_reload ? 'yes' : 'no'}</MetadataListItem>
          <MetadataListItem label="watch heartbeat">{s.watch_heartbeat ?? 'not running'}</MetadataListItem>
          {drift ? (
            <MetadataListItem label="Drift">{`${s.drift.only_in_state} only in state, ${s.drift.only_in_file} only in file`}</MetadataListItem>
          ) : null}
          <MetadataListItem label="Config">
            <HStack gap={2} align="center">
              <ConfigState state={a.config.state} />
              {a.config.desired ? <Text>v{a.config.desired}</Text> : null}
              <Link href={`/agents/${a.id}/config`}>manage config</Link>
            </HStack>
          </MetadataListItem>
        </MetadataList>
      </Card>

      {!a.revoked && <ActionsSection a={a} act={act} />}

      <PageSection title="Health check">
        <Table
          data={a.check.map((f, i) => ({...f, key: i}))}
          idKey="key"
          columns={[
            {key: 'status', header: 'Status', renderCell: f => <CheckBadge worst={f.status} />},
            {key: 'check', header: 'Check'},
            {key: 'message', header: 'Message'},
          ]}
          emptyState={<EmptyState title="No check results reported yet." isCompact />}
        />
      </PageSection>

      <PageSection title={`Blocked paths (${a.blocks.length})`}>
        <BlocksTable a={a} act={act} />
      </PageSection>

      <PageSection
        title="Recent events"
        actions={<Link href={`/events?agent=${a.id}&range=all`}>All of this agent's events</Link>}>
        <EventsTable rows={a.recent_events} showAgent={false} />
      </PageSection>
    </VStack>
  );
}

function ActionsSection({a, act}: {a: AgentDetail; act: Act}) {
  const [host, setHost] = useState('');
  const [path, setPath] = useState('');
  const [ttl, setTtl] = useState('');
  const [reason, setReason] = useState('');
  const [isBusy, setBusy] = useState(false);
  const ttlOptions = a.command_ttls.map(t => ({value: t || 'default', label: t || 'default (block.duration)'}));

  async function block() {
    setBusy(true);
    const ok = await act('/commands/block', {host, path, ttl, reason}, `Block queued for ${a.name}.`);
    setBusy(false);
    if (ok) {
      setPath('');
      setReason('');
    }
  }

  return (
    <PageSection
      title="Actions"
      actions={
        <ConfirmButton
          label="Prune expired blocks"
          title="Prune expired blocks?"
          description={`${a.name} removes every expired block at its next sync.`}
          actionLabel="Prune"
          onConfirm={() => act('/commands/prune', {}, `Prune queued for ${a.name}.`)}
        />
      }>
      <Card>
        <VStack gap={3}>
          <HStack gap={3} align="end" wrap="wrap">
            <TextInput label="Site" value={host} onChange={setHost} placeholder={a.site_names[0] ?? 'example.com'} width={240} />
            <TextInput label="Path" value={path} onChange={setPath} placeholder="/wp-content/old.php" width={300} />
            <Selector label="Block for" value={ttl || 'default'} onChange={v => setTtl(!v || v === 'default' ? '' : v)} options={ttlOptions} width={220} />
            <TextInput label="Reason" value={reason} onChange={v => setReason(v.slice(0, 200))} isOptional width={220} />
            <Button label="Block path" variant="primary" isLoading={isBusy} isDisabled={!host || !path} onClick={() => void block()} />
          </HStack>
          {a.site_names.length > 0 && (
            <Text type="supporting" color="secondary">
              Sites this server reports: {a.site_names.join(', ')}
            </Text>
          )}
          <Text type="supporting" color="secondary">
            Commands go to the agent at its next sync (every 15 seconds) and run as matchbox-defender with --source dashboard.
          </Text>
        </VStack>
      </Card>
      {a.commands.length > 0 && (
        <Table
          density="compact"
          data={a.commands}
          idKey="id"
          columns={[
            {key: 'id', header: '#', align: 'end'},
            {key: 'created', header: 'Queued', width: pixel(200), renderCell: c => utc(c.created)},
            {key: 'created_by', header: 'By', renderCell: c => c.created_by ?? '–'},
            {key: 'command', header: 'Command', renderCell: c => <Code>{[c.action, ...c.args].join(' ')}</Code>},
            {key: 'state', header: 'State', renderCell: c => <CommandState state={c.state} />},
            {key: 'summary', header: 'Result'},
          ]}
        />
      )}
    </PageSection>
  );
}

function BlocksTable({a, act}: {a: AgentDetail; act: Act}) {
  const [pin, setPin] = useState<Record<string, boolean>>({});
  const rows = a.blocks.map((b, i) => ({...b, key: i, id: JSON.stringify([b.host, b.path])}));
  const canUnblock = (b: Block) => !a.revoked && b.host !== null && b.path !== null;
  return (
    <Table
      density="compact"
      data={rows}
      idKey="key"
      columns={[
        {key: 'host', header: 'Site', renderCell: b => b.host ?? '–'},
        {key: 'path', header: 'Path', width: proportional(2), renderCell: b => <Code>{b.path ?? '–'}</Code>},
        {key: 'added', header: 'Added', width: pixel(190), renderCell: b => b.added ?? '–'},
        {key: 'expires', header: 'Expires', width: pixel(190), renderCell: b => (b.expires ?? 'never') + (b.expired ? ' (expired)' : '')},
        {key: 'hits', header: 'Hits', align: 'end', renderCell: b => b.hits ?? '–'},
        {key: 'clients', header: 'Clients', align: 'end', renderCell: b => b.clients ?? '–'},
        {key: 'source', header: 'Source'},
        {key: 'reason', header: 'Reason'},
        ...(a.revoked
          ? []
          : [
              {
                key: 'actions',
                header: '',
                width: pixel(190),
                renderCell: (b: (typeof rows)[number]) =>
                  canUnblock(b) ? (
                    <HStack gap={2} align="center">
                      <Button
                        label="Unblock"
                        size="sm"
                        clickAction={async () => {
                          const ok = await act('/commands/unblock', {host: b.host, path: b.path, pin: !!pin[b.id]}, `Unblock queued for ${b.path}.`);
                          if (ok) setPin(p => ({...p, [b.id]: false}));
                        }}
                      />
                      <CheckboxInput
                        label="pin"
                        size="sm"
                        value={!!pin[b.id]}
                        onChange={v => setPin(p => ({...p, [b.id]: v}))}
                      />
                    </HStack>
                  ) : null,
              },
            ]),
      ]}
      emptyState={<EmptyState title="No paths blocked." isCompact />}
    />
  );
}
