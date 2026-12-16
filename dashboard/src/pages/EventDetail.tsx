import {useParams} from 'react-router';
import {VStack} from '@astryxdesign/core/VStack';
import {Card} from '@astryxdesign/core/Card';
import {Link} from '@astryxdesign/core/Link';
import {Code} from '@astryxdesign/core/Code';
import {CodeBlock} from '@astryxdesign/core/CodeBlock';
import {MetadataList, MetadataListItem} from '@astryxdesign/core/MetadataList';
import {Page, PageSection} from '../components/Page';
import {eventsHref, utc} from '../format';
import {useApi} from '../useApi';
import type {EventDetail} from '../types';

export function EventDetailPage() {
  const {id} = useParams();
  const {data: e, error, isLoading} = useApi<EventDetail>(`/events/${id}`);
  const record = e ? (typeof e.record === 'string' ? e.record : JSON.stringify(e.record, null, 2)) : '';
  return (
    <Page title={`Event #${id}`} isLoading={isLoading} error={error} hasData={!!e}>
      {e && (
        <VStack gap={8}>
          <Card>
            <MetadataList columns="multi">
              <MetadataListItem label="Time">{utc(e.ts)}</MetadataListItem>
              <MetadataListItem label="Agent">
                <Link href={`/agents/${e.agent_id}`}>{e.agent}</Link>
              </MetadataListItem>
              <MetadataListItem label="Event">{e.label}</MetadataListItem>
              <MetadataListItem label="Site">{e.host || '–'}</MetadataListItem>
              <MetadataListItem label="Path">
                <Code>{e.path || '–'}</Code>
              </MetadataListItem>
              <MetadataListItem label="Source">{e.source || '–'}</MetadataListItem>
              <MetadataListItem label="Reason">{e.reason || '–'}</MetadataListItem>
              <MetadataListItem label="Received">{utc(e.received)}</MetadataListItem>
              {e.host ? (
                <MetadataListItem label="More">
                  <Link href={eventsHref({host: e.host, range: '7d'})}>This site's events, last 7 days</Link>
                </MetadataListItem>
              ) : null}
            </MetadataList>
          </Card>
          <PageSection title="Record">
            <CodeBlock code={record} language="json" width="100%" isWrapped />
          </PageSection>
        </VStack>
      )}
    </Page>
  );
}
