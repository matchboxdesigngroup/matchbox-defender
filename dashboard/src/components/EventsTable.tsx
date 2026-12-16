import {Link} from '@astryxdesign/core/Link';
import {Code} from '@astryxdesign/core/Code';
import {Table, pixel, proportional} from '@astryxdesign/core/Table';
import {EmptyState} from '@astryxdesign/core/EmptyState';
import {utc} from '../format';
import type {EventRow} from '../types';

const dash = (v: unknown) => (v === null || v === undefined || v === '' ? '' : String(v));

export function EventsTable({rows, showAgent = true}: {rows: EventRow[]; showAgent?: boolean}) {
  return (
    <Table
      density="compact"
      data={rows}
      idKey="id"
      columns={[
        {key: 'ts', header: 'Time', width: pixel(200), renderCell: r => <Link href={`/events/${r.id}`}>{utc(r.ts)}</Link>},
        ...(showAgent
          ? [{key: 'agent', header: 'Agent', renderCell: (r: EventRow) => <Link href={`/agents/${r.agent_id}`}>{r.agent ?? '#' + r.agent_id}</Link>}]
          : []),
        {key: 'label', header: 'Event'},
        {key: 'host', header: 'Site', width: proportional(1, {minWidth: 180}), renderCell: r => dash(r.host)},
        {key: 'path', header: 'Path', width: proportional(2), renderCell: r => (r.path ? <Code>{r.path}</Code> : '')},
        {key: 'hits', header: 'Hits', align: 'end', renderCell: r => dash(r.hits)},
        {key: 'clients', header: 'Clients', align: 'end', renderCell: r => dash(r.clients)},
        {key: 'source', header: 'Source', renderCell: r => dash(r.source)},
        {key: 'reason', header: 'Reason', renderCell: r => dash(r.reason)},
      ]}
      emptyState={<EmptyState title="No events" isCompact />}
    />
  );
}
