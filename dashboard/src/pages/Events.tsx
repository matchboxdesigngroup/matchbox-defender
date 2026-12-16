import {useEffect, useState} from 'react';
import {useSearchParams} from 'react-router';
import {VStack} from '@astryxdesign/core/VStack';
import {HStack} from '@astryxdesign/core/HStack';
import {Card} from '@astryxdesign/core/Card';
import {Text} from '@astryxdesign/core/Text';
import {Link} from '@astryxdesign/core/Link';
import {TextInput} from '@astryxdesign/core/TextInput';
import {Selector} from '@astryxdesign/core/Selector';
import {Button} from '@astryxdesign/core/Button';
import {Pagination} from '@astryxdesign/core/Pagination';
import {Page} from '../components/Page';
import {EventsTable} from '../components/EventsTable';
import {plural, query} from '../format';
import {useApi} from '../useApi';
import type {EventsPayload} from '../types';

const FIELDS = ['agent', 'event', 'source', 'mode', 'host', 'q', 'range', 'since', 'until'] as const;
type Field = (typeof FIELDS)[number];
type Filter = Record<Field, string>;
// Selector values cannot be empty strings, so "any" stands for "no filter".
const ANY = '_any';

function fromParams(params: URLSearchParams): Filter {
  const f = Object.fromEntries(FIELDS.map(k => [k, params.get(k) ?? ''])) as Filter;
  if (!f.range) f.range = f.since || f.until ? 'custom' : '24h';
  return f;
}

function toQuery(f: Filter, page?: number) {
  const out: Record<string, string | number> = {};
  for (const k of FIELDS) {
    if ((k === 'since' || k === 'until') && f.range !== 'custom') continue;
    if (f[k]) out[k] = f[k];
  }
  if (page && page > 1) out.page = page;
  return query(out);
}

const RANGE_LABEL = (r: string) => (r === 'all' ? 'All time' : r === 'custom' ? 'From / to' : 'Last ' + r);

export function EventsPage() {
  const [params, setParams] = useSearchParams();
  const applied = fromParams(params);
  const page = Math.max(1, Number(params.get('page')) || 1);
  const apiQuery = toQuery(applied, page);
  const {data, error, isLoading} = useApi<EventsPayload>('/events' + apiQuery);
  const [draft, setDraft] = useState<Filter>(applied);

  // A link to a filtered view (from the overview, say) replaces the draft.
  useEffect(() => setDraft(fromParams(params)), [params]);

  const set = (k: Field) => (v: string | null) => setDraft(d => ({...d, [k]: !v || v === ANY ? '' : v}));
  const apply = () => setParams(new URLSearchParams(toQuery(draft).slice(1)));
  const exportQuery = toQuery(applied);

  const o = data?.options;
  return (
    <Page title="Events" isLoading={isLoading} error={error} hasData={!!data}>
      {data && o && (
        <VStack gap={4}>
          <Card>
            <form
              onSubmit={e => {
                e.preventDefault();
                apply();
              }}>
              <HStack gap={3} align="end" wrap="wrap">
                <Selector
                  label="Agent"
                  value={draft.agent || ANY}
                  onChange={set('agent')}
                  options={[{value: ANY, label: 'All agents'}, ...o.agents.map(a => ({value: String(a.id), label: a.name}))]}
                  hasSearch={o.agents.length > 8}
                  width={170}
                />
                <Selector
                  label="Event"
                  value={draft.event || ANY}
                  onChange={set('event')}
                  options={[
                    {value: ANY, label: 'All events'},
                    ...o.events.map(e => ({value: e, label: e})),
                    ...(o.would_block ? [{value: 'would_block', label: 'would block (observe)'}] : []),
                  ]}
                  width={190}
                />
                <Selector
                  label="Source"
                  value={draft.source || ANY}
                  onChange={set('source')}
                  options={[{value: ANY, label: 'Any'}, ...o.sources.map(s => ({value: s, label: s}))]}
                  width={150}
                />
                <Selector
                  label="Mode"
                  value={draft.mode || ANY}
                  onChange={set('mode')}
                  options={[
                    {value: ANY, label: 'Any'},
                    {value: 'enforce', label: 'enforce'},
                    {value: 'observe', label: 'observe'},
                  ]}
                  width={130}
                />
                <TextInput label="Site" value={draft.host} onChange={set('host')} width={190} />
                <TextInput label="Search path, reason, site" value={draft.q} onChange={set('q')} width={220} />
                <Selector
                  label="Time"
                  value={draft.range}
                  onChange={v => setDraft(d => ({...d, range: v ?? '24h'}))}
                  options={o.ranges.map(r => ({value: r, label: RANGE_LABEL(r)}))}
                  width={150}
                />
                {draft.range === 'custom' && (
                  <>
                    <TextInput label="From (UTC)" value={draft.since} onChange={set('since')} placeholder="2026-12-15 08:00" width={170} />
                    <TextInput label="To (UTC)" value={draft.until} onChange={set('until')} placeholder="2026-12-15" width={170} />
                  </>
                )}
                <Button label="Filter" type="submit" variant="primary" />
                <Button label="Reset" variant="ghost" href="/events" />
              </HStack>
            </form>
          </Card>
          <HStack justify="between" align="center" wrap="wrap" gap={3}>
            <Text color="secondary">{plural(data.total, 'event')}</Text>
            <HStack gap={3} align="center">
              <Text color="secondary">Export:</Text>
              <Link href={'/events.csv' + exportQuery} download>
                CSV
              </Link>
              <Link href={'/events.ndjson' + exportQuery} download>
                NDJSON
              </Link>
            </HStack>
          </HStack>
          <EventsTable rows={data.rows} />
          {data.pages > 1 && (
            <Pagination
              page={data.page}
              totalPages={data.pages}
              totalItems={data.total}
              pageSize={data.page_size}
              onChange={p => setParams(new URLSearchParams(toQuery(applied, p).slice(1)))}
              getPageHref={p => '/events' + toQuery(applied, p)}
            />
          )}
        </VStack>
      )}
    </Page>
  );
}
