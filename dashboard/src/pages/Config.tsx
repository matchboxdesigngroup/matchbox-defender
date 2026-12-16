import {VStack} from '@astryxdesign/core/VStack';
import {Text} from '@astryxdesign/core/Text';
import {Link} from '@astryxdesign/core/Link';
import {Table} from '@astryxdesign/core/Table';
import {EmptyState} from '@astryxdesign/core/EmptyState';
import {Page, PageSection} from '../components/Page';
import {ConfigState} from '../components/Badges';
import {ConfigEditor} from '../components/ConfigEditor';
import {HistoryTable} from '../components/History';
import {useApi} from '../useApi';
import type {FleetConfig} from '../types';

export function ConfigPage() {
  const {data, error, isLoading, reload} = useApi<FleetConfig>('/config');
  return (
    <Page title="Config" isLoading={isLoading} error={error} hasData={!!data}>
      {data && (
        <VStack gap={8}>
          <Text color="secondary">
            The fleet config is sent to every agent with managed config turned on, unless that agent has its own
            override. Agents validate it again, back up their file, reload watch, and roll back if anything fails.
          </Text>
          <PageSection title={data.version ? `Fleet config (v${data.version})` : 'Fleet config (not saved yet)'}>
            <ConfigEditor path="/config" text={data.text} onSaved={reload} />
          </PageSection>
          <PageSection title="Agents">
            <Table
              data={data.agents}
              idKey="id"
              columns={[
                {key: 'name', header: 'Agent', renderCell: a => <Link href={`/agents/${a.id}/config`}>{a.name}</Link>},
                {key: 'managed', header: 'Managed', renderCell: a => (a.managed ? 'on' : 'off')},
                {key: 'source', header: 'Source', renderCell: a => a.source ?? '–'},
                {key: 'desired', header: 'Desired', renderCell: a => (a.desired ? `v${a.desired}` : '–')},
                {key: 'applied', header: 'Applied', renderCell: a => (a.applied ? `v${a.applied}` : '–')},
                {key: 'state', header: 'State', renderCell: a => <ConfigState state={a.state} />},
                {key: 'error', header: 'Last error', renderCell: a => a.error ?? ''},
              ]}
              emptyState={<EmptyState title="No agents yet." isCompact />}
            />
          </PageSection>
          <PageSection title="History">
            <HistoryTable rows={data.history} />
          </PageSection>
        </VStack>
      )}
    </Page>
  );
}
