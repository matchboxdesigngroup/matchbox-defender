import {Link} from '@astryxdesign/core/Link';
import {Text} from '@astryxdesign/core/Text';
import {Table, pixel} from '@astryxdesign/core/Table';
import {EmptyState} from '@astryxdesign/core/EmptyState';
import {utc} from '../format';
import type {VersionRow} from '../types';

export function HistoryTable({rows, showScope = true, empty = 'No config saved yet.'}: {rows: VersionRow[]; showScope?: boolean; empty?: string}) {
  return (
    <Table
      density="compact"
      data={rows}
      idKey="id"
      columns={[
        {key: 'id', header: 'Version', renderCell: r => <Link href={`/config/versions/${r.id}`}>v{r.id}</Link>},
        ...(showScope
          ? [
              {
                key: 'scope',
                header: 'Scope',
                renderCell: (r: VersionRow) =>
                  r.agent_id === null ? (
                    'fleet'
                  ) : (
                    <Text>
                      override for <Link href={`/agents/${r.agent_id}/config`}>{r.agent ?? '#' + r.agent_id}</Link>
                    </Text>
                  ),
              },
            ]
          : []),
        {key: 'created', header: 'Saved', width: pixel(200), renderCell: r => utc(r.created)},
        {key: 'author', header: 'By', renderCell: r => r.author ?? '–'},
        {key: 'comment', header: 'Comment', renderCell: r => (r.removed ? '(override removed) ' : '') + (r.comment ?? '')},
        {key: 'view', header: '', align: 'end', renderCell: r => <Link href={`/config/versions/${r.id}`}>view / diff</Link>},
      ]}
      emptyState={<EmptyState title={empty} isCompact />}
    />
  );
}
