import {useSearchParams} from 'react-router';
import {VStack} from '@astryxdesign/core/VStack';
import {HStack} from '@astryxdesign/core/HStack';
import {Grid} from '@astryxdesign/core/Grid';
import {Card} from '@astryxdesign/core/Card';
import {Text} from '@astryxdesign/core/Text';
import {Link} from '@astryxdesign/core/Link';
import {Code} from '@astryxdesign/core/Code';
import {Table} from '@astryxdesign/core/Table';
import {EmptyState} from '@astryxdesign/core/EmptyState';
import {Collapsible} from '@astryxdesign/core/Collapsible';
import {SegmentedControl, SegmentedControlItem} from '@astryxdesign/core/SegmentedControl';
import {Page, PageSection} from '../components/Page';
import {AgentState, Severity} from '../components/Badges';
import {BlocksChart, MiniBar} from '../components/Chart';
import {ago, bucketLabel, eventsHref} from '../format';
import {useApi} from '../useApi';
import type {Overview} from '../types';

function Tile({label, value, href}: {label: string; value: number | string; href?: string}) {
  return (
    <Card>
      <VStack gap={1}>
        <Text type="supporting" color="secondary">
          {label}
        </Text>
        <Text size="3xl" weight="semibold" hasTabularNumbers>
          {href ? (
            <Link href={href} color="inherit" type="inherit">
              {value}
            </Link>
          ) : (
            value
          )}
        </Text>
      </VStack>
    </Card>
  );
}

const PER = {300: '5 minutes', 3600: 'hour', 86400: 'day'} as Record<number, string>;

export function OverviewPage() {
  const [params, setParams] = useSearchParams();
  const range = params.get('range') || '24h';
  const {data, error, isLoading} = useApi<Overview>('/overview?range=' + encodeURIComponent(range));
  const rng = data?.range ?? range;
  const ev = (filters: Record<string, string>) => eventsHref({...filters, range: rng});

  return (
    <Page
      title="Overview"
      isLoading={isLoading}
      error={error}
      hasData={!!data}
      actions={
        <SegmentedControl label="Time range" value={rng} onChange={v => setParams({range: v})}>
          {(data?.ranges ?? ['1h', '24h', '7d', '30d']).map(r => (
            <SegmentedControlItem key={r} value={r} label={'Last ' + r} />
          ))}
        </SegmentedControl>
      }>
      {data && <OverviewBody data={data} ev={ev} />}
    </Page>
  );
}

function OverviewBody({data, ev}: {data: Overview; ev: (f: Record<string, string>) => string}) {
  const t = data.tiles;
  const sitePeak = Math.max(0, ...data.top_sites.map(s => s.blocks));
  const busy = data.timeline.series.filter(p => p.auto || p.manual);
  return (
    <VStack gap={8}>
      <Grid columns={{minWidth: 170}} gap={3}>
        <Tile label="Agents online" value={`${t.agents_online} / ${t.agents_total}`} href="/agents" />
        <Tile label="Paths blocked now" value={t.blocked_now} />
        <Tile label="Blocks" value={t.blocks} href={ev({event: 'block'})} />
        <Tile label="Would block (observe)" value={t.would_block} href={ev({event: 'would_block'})} />
        <Tile label="Unblocks" value={t.unblocks} href={ev({event: 'unblock'})} />
        <Tile label="Circuit-breaker trips" value={t.circuit_breaker} href={ev({event: 'circuit_breaker'})} />
        <Tile label="Failed applies" value={t.apply_failed} href={ev({event: 'apply_failed'})} />
      </Grid>

      {data.attention.length > 0 && (
        <PageSection title="Needs attention">
          <Card>
            <VStack gap={2}>
              {data.attention.map((item, i) => (
                <HStack key={i} gap={2} align="center">
                  <Severity severity={item.severity} />
                  <Text>
                    <Link href={item.href}>{item.label}</Link>
                    {item.text}
                  </Text>
                </HStack>
              ))}
            </VStack>
          </Card>
        </PageSection>
      )}

      <PageSection title={`Blocks per ${PER[data.timeline.bucket] ?? 'bucket'}`}>
        <Card>
          <VStack gap={3}>
            <BlocksChart series={data.timeline.series} bucket={data.timeline.bucket} />
            <HStack gap={4} align="center">
              <HStack gap={1.5} align="center">
                <span className="md-legend s1" aria-hidden="true" />
                <Text size="sm">Automatic</Text>
              </HStack>
              <HStack gap={1.5} align="center">
                <span className="md-legend s2" aria-hidden="true" />
                <Text size="sm">Manual or dashboard</Text>
              </HStack>
            </HStack>
            <Collapsible trigger={<Text>Show as table</Text>} defaultIsOpen={false}>
              <Table
                density="compact"
                data={busy}
                idKey="start"
                columns={[
                  {key: 'start', header: 'Starting (UTC)', renderCell: p => bucketLabel(p.start, data.timeline.bucket)},
                  {key: 'auto', header: 'Automatic', align: 'end'},
                  {key: 'manual', header: 'Manual', align: 'end'},
                ]}
                emptyState={<EmptyState title="No blocks in this range." isCompact />}
              />
            </Collapsible>
          </VStack>
        </Card>
      </PageSection>

      <Grid columns={{minWidth: 760, max: 2}} gap={8}>
        <PageSection title="Top sites">
          <Table
            data={data.top_sites}
            idKey="host"
            columns={[
              {key: 'host', header: 'Site', renderCell: r => <Link href={ev({host: r.host, event: 'block'})}>{r.host}</Link>},
              {key: 'blocks', header: 'Blocks', align: 'end', renderCell: r => <Link href={ev({host: r.host, event: 'block'})}>{r.blocks}</Link>},
              {key: 'bar', header: '', renderCell: r => <MiniBar value={r.blocks} peak={sitePeak} />},
              {key: 'paths', header: 'Paths', align: 'end'},
            ]}
            emptyState={<EmptyState title="No blocks in this range." isCompact />}
          />
        </PageSection>
        <PageSection title="Top paths">
          <Table
            data={data.top_paths.map((r, i) => ({...r, key: i}))}
            idKey="key"
            columns={[
              {key: 'host', header: 'Site', renderCell: r => r.host ?? '–'},
              {
                key: 'path',
                header: 'Path',
                renderCell: r => (
                  <Link href={ev({host: r.host ?? '', q: r.path, event: 'block'})}>
                    <Code>{r.path}</Code>
                  </Link>
                ),
              },
              {key: 'blocks', header: 'Blocks', align: 'end'},
              {key: 'hits', header: 'Peak hits', align: 'end', renderCell: r => r.hits ?? '–'},
              {key: 'clients', header: 'Peak clients', align: 'end', renderCell: r => r.clients ?? '–'},
            ]}
            emptyState={<EmptyState title="No blocks in this range." isCompact />}
          />
        </PageSection>
      </Grid>

      <PageSection title="Agents">
        <Table
          data={data.agents}
          idKey="id"
          columns={[
            {key: 'name', header: 'Agent', renderCell: a => <Link href={`/agents/${a.id}`}>{a.name}</Link>},
            {key: 'state', header: 'State', renderCell: a => <AgentState state={a.state} />},
            {key: 'mode', header: 'Mode'},
            {
              key: 'blocks_in_range',
              header: 'Blocks in range',
              align: 'end',
              renderCell: a => <Link href={ev({agent: String(a.id), event: 'block'})}>{a.blocks_in_range}</Link>,
            },
            {key: 'blocked_count', header: 'Blocked now', align: 'end', renderCell: a => a.blocked_count ?? '–'},
            {key: 'last_seen', header: 'Last seen', renderCell: a => ago(a.last_seen, data.now)},
          ]}
          emptyState={<EmptyState title="No agents yet" description="Enroll a server from the Agents page." isCompact />}
        />
      </PageSection>
    </VStack>
  );
}
