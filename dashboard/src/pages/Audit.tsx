import {useEffect, useState} from 'react';
import {useSearchParams} from 'react-router';
import {VStack} from '@astryxdesign/core/VStack';
import {HStack} from '@astryxdesign/core/HStack';
import {Card} from '@astryxdesign/core/Card';
import {Text} from '@astryxdesign/core/Text';
import {TextInput} from '@astryxdesign/core/TextInput';
import {Selector} from '@astryxdesign/core/Selector';
import {Button} from '@astryxdesign/core/Button';
import {Table, pixel} from '@astryxdesign/core/Table';
import {EmptyState} from '@astryxdesign/core/EmptyState';
import {Pagination} from '@astryxdesign/core/Pagination';
import {Page} from '../components/Page';
import {plural, query, utc} from '../format';
import {useApi} from '../useApi';
import type {AuditPayload} from '../types';

const ANY = '_any';

export function AuditPage() {
  const [params, setParams] = useSearchParams();
  const user = params.get('user') ?? '';
  const action = params.get('action') ?? '';
  const page = Math.max(1, Number(params.get('page')) || 1);
  const {data, error, isLoading} = useApi<AuditPayload>('/audit' + query({user, action, page: page > 1 ? page : null}));
  const [draftUser, setDraftUser] = useState(user);
  const [draftAction, setDraftAction] = useState(action);
  useEffect(() => {
    setDraftUser(user);
    setDraftAction(action);
  }, [user, action]);

  const go = (u: string, a: string, p?: number) =>
    setParams(new URLSearchParams(query({user: u, action: a, page: p && p > 1 ? p : null}).slice(1)));

  return (
    <Page title="Audit log" isLoading={isLoading} error={error} hasData={!!data}>
      {data && (
        <VStack gap={4}>
          <Card>
            <form
              onSubmit={e => {
                e.preventDefault();
                go(draftUser.trim(), draftAction);
              }}>
              <HStack gap={3} align="end" wrap="wrap">
                <TextInput label="User" value={draftUser} onChange={setDraftUser} width={200} />
                <Selector
                  label="Action"
                  value={draftAction || ANY}
                  onChange={v => setDraftAction(!v || v === ANY ? '' : v)}
                  options={[{value: ANY, label: 'Any'}, ...data.actions.map(a => ({value: a, label: a}))]}
                  hasSearch={data.actions.length > 10}
                  width={240}
                />
                <Button label="Filter" type="submit" variant="primary" />
                <Button label="Reset" variant="ghost" href="/audit" />
              </HStack>
            </form>
          </Card>
          <Text color="secondary">{plural(data.total, 'entry').replace('entrys', 'entries')}</Text>
          <Table
            density="compact"
            data={data.rows}
            idKey="id"
            columns={[
              {key: 'ts', header: 'Time', width: pixel(200), renderCell: r => utc(r.ts)},
              {key: 'username', header: 'User', renderCell: r => r.username ?? '–'},
              {key: 'action', header: 'Action'},
              {key: 'target', header: 'Target', renderCell: r => r.target ?? ''},
              {key: 'detail', header: 'Detail', renderCell: r => r.detail ?? ''},
              {key: 'ip', header: 'Address', renderCell: r => r.ip ?? ''},
            ]}
            emptyState={<EmptyState title="No entries." isCompact />}
          />
          {data.pages > 1 && (
            <Pagination
              page={data.page}
              totalPages={data.pages}
              totalItems={data.total}
              pageSize={data.page_size}
              onChange={p => go(user, action, p)}
              getPageHref={p => '/audit' + query({user, action, page: p > 1 ? p : null})}
            />
          )}
        </VStack>
      )}
    </Page>
  );
}
