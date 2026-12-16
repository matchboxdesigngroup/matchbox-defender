import {useState} from 'react';
import {VStack} from '@astryxdesign/core/VStack';
import {HStack} from '@astryxdesign/core/HStack';
import {Card} from '@astryxdesign/core/Card';
import {Text} from '@astryxdesign/core/Text';
import {Link} from '@astryxdesign/core/Link';
import {Table, pixel} from '@astryxdesign/core/Table';
import {EmptyState} from '@astryxdesign/core/EmptyState';
import {TextInput} from '@astryxdesign/core/TextInput';
import {Selector} from '@astryxdesign/core/Selector';
import {Button} from '@astryxdesign/core/Button';
import {Banner} from '@astryxdesign/core/Banner';
import {CodeBlock} from '@astryxdesign/core/CodeBlock';
import {useToast} from '@astryxdesign/core/Toast';
import {Page, PageSection} from '../components/Page';
import {AgentState, CheckBadge} from '../components/Badges';
import {ConfirmButton} from '../components/Confirm';
import {api, ApiError} from '../api';
import {ago, utc} from '../format';
import {useApi} from '../useApi';
import type {AgentsPayload} from '../types';

interface Created {
  token: string;
  commands: string[];
}

export function AgentsPage() {
  const {data, error, isLoading, reload} = useApi<AgentsPayload>('/agents');
  return (
    <Page title="Agents" isLoading={isLoading} error={error} hasData={!!data}>
      {data && (
        <VStack gap={8}>
          <Table
            data={data.agents}
            idKey="id"
            columns={[
              {key: 'name', header: 'Agent', renderCell: a => <Link href={`/agents/${a.id}`}>{a.name}</Link>},
              {key: 'state', header: 'State', renderCell: a => <AgentState state={a.state} />},
              {key: 'last_seen', header: 'Last seen', renderCell: a => ago(a.last_seen, data.now)},
              {key: 'version', header: 'Version', renderCell: a => a.version ?? '–'},
              {key: 'mode', header: 'Mode'},
              {key: 'blocked_count', header: 'Blocked paths', align: 'end', renderCell: a => a.blocked_count ?? '–'},
              {key: 'sites', header: 'Sites', align: 'end'},
              {key: 'check_worst', header: 'Check', renderCell: a => <CheckBadge worst={a.check_worst} />},
            ]}
            emptyState={
              <EmptyState
                title="No agents yet"
                description="Create an enrollment token below and run the command it shows on a server."
                isCompact
              />
            }
          />
          <EnrollSection data={data} onChange={reload} />
        </VStack>
      )}
    </Page>
  );
}

function EnrollSection({data, onChange}: {data: AgentsPayload; onChange: () => void}) {
  const [note, setNote] = useState('');
  const [ttl, setTtl] = useState('24h');
  const [uses, setUses] = useState('1');
  const [created, setCreated] = useState<Created | null>(null);
  const [isBusy, setBusy] = useState(false);
  const showToast = useToast();

  async function create() {
    setBusy(true);
    try {
      const res = await api.post<Created>('/agents/tokens', {note, ttl, uses: Number(uses)});
      setCreated(res);
      setNote('');
      onChange();
    } catch (e) {
      showToast({body: e instanceof ApiError ? e.message : 'Could not create the token.', type: 'error'});
    } finally {
      setBusy(false);
    }
  }

  async function revoke(id: number) {
    try {
      await api.post(`/agents/tokens/${id}/revoke`);
      showToast({body: 'Token revoked.'});
    } catch (e) {
      showToast({body: e instanceof ApiError ? e.message : 'Could not revoke the token.', type: 'error'});
    }
    onChange();
  }

  return (
    <>
      <PageSection title="Enroll a server">
        <VStack gap={4}>
          {created && (
            <Banner
              status="success"
              title="Enrollment token created"
              description="It is shown only once. On each server, as root:"
              collapsible={false}
              isDismissable
              onDismiss={() => setCreated(null)}>
              <CodeBlock code={created.commands.join('\n')} language="bash" width="100%" hasLanguageLabel={false} />
            </Banner>
          )}
          <Card>
            <HStack gap={3} align="end" wrap="wrap">
              <TextInput label="Note" value={note} onChange={v => setNote(v.slice(0, 200))} placeholder="e.g. web-03 rollout" width={260} />
              <Selector label="Valid for" value={ttl} onChange={v => setTtl(v ?? '24h')} options={data.token_ttls} width={140} />
              <Selector
                label="Servers"
                value={uses}
                onChange={v => setUses(v ?? '1')}
                options={data.token_uses.map(String)}
                width={120}
              />
              <Button label="Create enrollment token" variant="primary" isLoading={isBusy} onClick={() => void create()} />
            </HStack>
          </Card>
        </VStack>
      </PageSection>
      {data.tokens.length > 0 && (
        <PageSection title="Active enrollment tokens">
          <Table
            data={data.tokens}
            idKey="id"
            columns={[
              {key: 'note', header: 'Note', renderCell: t => t.note || '–'},
              {key: 'created_by', header: 'Created by', renderCell: t => t.created_by ?? '–'},
              {key: 'expires', header: 'Expires', width: pixel(200), renderCell: t => utc(t.expires)},
              {key: 'uses_left', header: 'Uses left', align: 'end'},
              {
                key: 'actions',
                header: '',
                align: 'end',
                renderCell: t => (
                  <ConfirmButton
                    label="Revoke"
                    size="sm"
                    title="Revoke this enrollment token?"
                    description="Servers that have not enrolled with it yet will no longer be able to. Agents already enrolled keep working."
                    variant="destructive"
                    onConfirm={() => revoke(t.id)}
                  />
                ),
              },
            ]}
          />
          <Text type="supporting" color="secondary">
            A token enrolls up to its number of servers before it expires.
          </Text>
        </PageSection>
      )}
    </>
  );
}
