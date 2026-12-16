import {useParams} from 'react-router';
import {VStack} from '@astryxdesign/core/VStack';
import {HStack} from '@astryxdesign/core/HStack';
import {Card} from '@astryxdesign/core/Card';
import {Text} from '@astryxdesign/core/Text';
import {Link} from '@astryxdesign/core/Link';
import {Button} from '@astryxdesign/core/Button';
import {toml} from '@astryxdesign/core/CodeBlock/languages/toml';
import {CodeBlock} from '@astryxdesign/core/CodeBlock';
import {MetadataList, MetadataListItem} from '@astryxdesign/core/MetadataList';
import {useToast} from '@astryxdesign/core/Toast';
import {Page, PageSection} from '../components/Page';
import {ConfigState} from '../components/Badges';
import {ConfirmButton} from '../components/Confirm';
import {ConfigEditor} from '../components/ConfigEditor';
import {HistoryTable} from '../components/History';
import {api, ApiError} from '../api';
import {utc} from '../format';
import {useApi} from '../useApi';
import type {AgentConfig} from '../types';

const SOURCE: Record<string, string> = {override: "this agent's override", fleet: 'fleet config'};

export function AgentConfigPage() {
  const {id} = useParams();
  const {data: a, error, isLoading, reload} = useApi<AgentConfig>(`/agents/${id}/config`);
  const showToast = useToast();

  async function post(path: string, body: unknown, done: string) {
    try {
      await api.post(`/agents/${id}/config${path}`, body);
      showToast({body: done});
    } catch (e) {
      showToast({body: e instanceof ApiError ? e.message : 'Request failed.', type: 'error'});
    }
    reload();
  }

  const actions = a && (
    <HStack gap={2}>
      {a.managed ? (
        <Button label="Stop managing config" clickAction={() => post('/managed', {managed: false}, 'Config management turned off.')} />
      ) : (
        <ConfirmButton
          label="Manage this agent's config"
          title={`Manage ${a.name}'s config?`}
          description="At its next sync the agent replaces its defender.conf with the desired version shown below. Save the file on the server as an override first to keep it."
          actionLabel="Turn on"
          variant="primary"
          onConfirm={() => post('/managed', {managed: true}, 'Config management turned on.')}
        />
      )}
      {a.has_override && (
        <ConfirmButton
          label="Remove override"
          title="Remove this agent's override?"
          description="The agent goes back to the fleet config at its next sync. The override stays in the history and can be restored."
          actionLabel="Remove"
          onConfirm={() => post('/override/remove', {}, 'Override removed.')}
        />
      )}
    </HStack>
  );

  return (
    <Page title={a ? `${a.name}: config` : 'Agent config'} isLoading={isLoading} error={error} hasData={!!a} actions={actions}>
      {a && (
        <VStack gap={8}>
          <Card>
            <MetadataList columns="multi">
              <MetadataListItem label="Agent">
                <Link href={`/agents/${a.id}`}>{a.name}</Link>
              </MetadataListItem>
              <MetadataListItem label="Managed">{a.managed ? 'on' : 'off (the agent keeps its own file)'}</MetadataListItem>
              <MetadataListItem label="Source">{a.source ? SOURCE[a.source] : 'nothing saved yet'}</MetadataListItem>
              <MetadataListItem label="Desired">{a.desired ? `v${a.desired}` : '–'}</MetadataListItem>
              <MetadataListItem label="Applied">{a.applied ? `v${a.applied} ${a.applied_at ?? ''}` : '–'}</MetadataListItem>
              <MetadataListItem label="State">
                <ConfigState state={a.state} />
              </MetadataListItem>
              {a.error ? <MetadataListItem label="Last error">{a.error}</MetadataListItem> : null}
              {a.note ? <MetadataListItem label="Note">{a.note}</MetadataListItem> : null}
            </MetadataList>
          </Card>
          <PageSection title="Override for this agent">
            <ConfigEditor path={`/agents/${a.id}/config`} text={a.text} onSaved={reload} />
          </PageSection>
          {a.local && (
            <PageSection title="File on the server">
              <Text type="supporting" color="secondary">
                Reported {utc(a.local.at)}
              </Text>
              <CodeBlock code={a.local.text} language={toml} hasLanguageLabel={false} width="100%" maxHeight={480} />
            </PageSection>
          )}
          <PageSection title="History">
            <HistoryTable rows={a.history} showScope={false} empty="No override saved for this agent." />
          </PageSection>
        </VStack>
      )}
    </Page>
  );
}
