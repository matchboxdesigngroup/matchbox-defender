import {VStack} from '@astryxdesign/core/VStack';
import {Text} from '@astryxdesign/core/Text';
import {Link} from '@astryxdesign/core/Link';
import {Code} from '@astryxdesign/core/Code';
import {Table, pixel} from '@astryxdesign/core/Table';
import {EmptyState} from '@astryxdesign/core/EmptyState';
import {useToast} from '@astryxdesign/core/Toast';
import {Page, PageSection} from '../components/Page';
import {FleetState} from '../components/Badges';
import {ConfirmButton} from '../components/Confirm';
import {api, ApiError} from '../api';
import {utc} from '../format';
import {useApi} from '../useApi';
import type {FleetPayload} from '../types';

export function FleetPage() {
  const {data, error, isLoading, reload} = useApi<FleetPayload>('/fleet');
  const showToast = useToast();

  async function cancel(id: number) {
    try {
      await api.post(`/fleet/${id}/cancel`);
      showToast({body: 'Stopped sharing that block.'});
    } catch (e) {
      showToast({body: e instanceof ApiError ? e.message : 'Request failed.', type: 'error'});
    }
    reload();
  }

  return (
    <Page title="Fleet blocks" isLoading={isLoading} error={error} hasData={!!data}>
      {data && (
        <VStack gap={8}>
          <Text color="secondary">
            IP blocks one server shared with the others. A server shares its automatic IP blocks when its defender.conf
            has [fleet] share = true, and applies the others' when [fleet] mode is observe or enforce.
          </Text>
          <PageSection title="Receiving servers">
            <Table
              data={data.receivers}
              idKey="id"
              columns={[
                {key: 'name', header: 'Agent', renderCell: r => <Link href={`/agents/${r.id}`}>{r.name}</Link>},
                {key: 'mode', header: 'Mode'},
              ]}
              emptyState={<EmptyState title="No server applies fleet blocks" description="[fleet] mode is off everywhere." isCompact />}
            />
          </PageSection>
          <PageSection title="Shared blocks">
            <Table
              density="compact"
              data={data.blocks}
              idKey="id"
              columns={[
                {key: 'ip', header: 'Network', renderCell: b => <Code>{b.ip}</Code>},
                {
                  key: 'origin_name',
                  header: 'From',
                  renderCell: b =>
                    b.origin_agent ? <Link href={`/agents/${b.origin_agent}`}>{b.origin_name ?? '#' + b.origin_agent}</Link> : (b.origin_name ?? '–'),
                },
                {key: 'source', header: 'Source', renderCell: b => b.source ?? '–'},
                {key: 'reason', header: 'Reason', renderCell: b => b.reason ?? '–'},
                {key: 'created', header: 'Shared', width: pixel(200), renderCell: b => utc(b.created)},
                {key: 'expires', header: 'Until', width: pixel(200), renderCell: b => (b.expires ? utc(b.expires) : 'permanent')},
                {key: 'state', header: 'State', renderCell: b => <FleetState state={b.state} />},
                {
                  key: 'actions',
                  header: '',
                  align: 'end',
                  renderCell: b =>
                    b.state === 'active' ? (
                      <ConfirmButton
                        label="Stop sharing"
                        size="sm"
                        title={`Stop sharing ${b.ip}?`}
                        description="Servers that applied it from the fleet remove it at their next sync. The server that shared it keeps its own block."
                        onConfirm={() => cancel(b.id)}
                      />
                    ) : null,
                },
              ]}
              emptyState={<EmptyState title="No server has shared a block yet." isCompact />}
            />
          </PageSection>
        </VStack>
      )}
    </Page>
  );
}
