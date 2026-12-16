import {useNavigate, useParams} from 'react-router';
import {VStack} from '@astryxdesign/core/VStack';
import {Text} from '@astryxdesign/core/Text';
import {Link} from '@astryxdesign/core/Link';
import {toml} from '@astryxdesign/core/CodeBlock/languages/toml';
import {CodeBlock} from '@astryxdesign/core/CodeBlock';
import {useToast} from '@astryxdesign/core/Toast';
import {Page, PageSection} from '../components/Page';
import {ConfirmButton} from '../components/Confirm';
import {api, ApiError} from '../api';
import {utc} from '../format';
import {useApi} from '../useApi';
import type {VersionDetail} from '../types';

export function ConfigVersionPage() {
  const {id} = useParams();
  const {data: v, error, isLoading} = useApi<VersionDetail>(`/config/versions/${id}`);
  const navigate = useNavigate();
  const showToast = useToast();

  const actions = v && v.text !== null && (
    <ConfirmButton
      label="Restore this version"
      title={`Restore v${v.id}?`}
      description={`This saves v${v.id}'s text as a new version${v.agent_id === null ? ' of the fleet config' : " of this agent's override"}. Managed agents apply it at their next sync.`}
      actionLabel="Restore"
      variant="primary"
      onConfirm={async () => {
        try {
          const res = await api.post<{version: number; agent_id: number | null}>(`/config/versions/${v.id}/restore`);
          showToast({body: `Restored as v${res.version}.`});
          navigate(res.agent_id ? `/agents/${res.agent_id}/config` : '/config');
        } catch (e) {
          showToast({body: e instanceof ApiError ? e.message : 'Could not restore.', type: 'error'});
        }
      }}
    />
  );

  return (
    <Page title={`Config v${id}`} isLoading={isLoading} error={error} hasData={!!v} actions={actions}>
      {v && (
        <VStack gap={8}>
          <Text color="secondary">
            {v.agent_id === null ? (
              'Fleet config'
            ) : (
              <>
                Override for <Link href={`/agents/${v.agent_id}/config`}>{v.agent ?? 'agent #' + v.agent_id}</Link>
              </>
            )}
            , saved {utc(v.created)} by {v.author ?? '–'}. {v.comment}
          </Text>
          {v.previous && (
            <PageSection title={`Changes from v${v.previous.id}`}>
              {v.previous.diff ? (
                <CodeBlock code={v.previous.diff} isDiff language={toml} width="100%" hasLanguageLabel={false} />
              ) : (
                <Text color="secondary">No changes.</Text>
              )}
            </PageSection>
          )}
          <PageSection title="Full text">
            {v.text !== null ? (
              <CodeBlock code={v.text} language={toml} hasLanguageLabel={false} width="100%" hasLineNumbers />
            ) : (
              <Text color="secondary">Override removed: the agent uses the fleet config.</Text>
            )}
          </PageSection>
        </VStack>
      )}
    </Page>
  );
}
