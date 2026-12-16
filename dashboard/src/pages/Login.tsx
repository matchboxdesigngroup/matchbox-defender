import {useEffect, useState, type FormEvent} from 'react';
import {Navigate, useSearchParams} from 'react-router';
import {Center} from '@astryxdesign/core/Center';
import {VStack} from '@astryxdesign/core/VStack';
import {Card} from '@astryxdesign/core/Card';
import {Heading} from '@astryxdesign/core/Heading';
import {Text} from '@astryxdesign/core/Text';
import {TextInput} from '@astryxdesign/core/TextInput';
import {Button} from '@astryxdesign/core/Button';
import {Banner} from '@astryxdesign/core/Banner';
import {api, ApiError} from '../api';
import type {Session} from '../session';

/** Only same-site paths: never //host or /\host (an open redirect). */
export function safeNext(next: string | null) {
  return next && /^\/(?![/\\])/.test(next) ? next : '/';
}

/** /login once signed in: go where the sign-in form was sending you. */
export function AfterLogin() {
  const [params] = useSearchParams();
  const next = safeNext(params.get('next'));
  const isServerUrl = isExport(next);
  useEffect(() => {
    if (isServerUrl) window.location.replace(next);
  }, [isServerUrl, next]);
  return isServerUrl ? null : <Navigate to={next} replace />;
}

/** CSV/NDJSON exports are served by the server, not routed by the app. */
function isExport(path: string) {
  return /^\/events\.(csv|ndjson)(\?|$)/.test(path);
}

export function LoginPage({onSignedIn}: {onSignedIn: (s: Session) => void}) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [isBusy, setBusy] = useState(false);
  async function submit(e?: FormEvent) {
    e?.preventDefault();
    setError('');
    setBusy(true);
    try {
      const s = await api.post<Session>('/login', {username, password});
      // The signed-in routes send /login?next=... on (AfterLogin).
      onSignedIn(s);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not reach the dashboard.');
      setPassword('');
    } finally {
      setBusy(false);
    }
  }

  return (
    <Center axis="both" padding={6} minHeight="100dvh">
      <VStack gap={4} hAlign="stretch" width="100%" maxWidth={400}>
        <Card padding={8} width="100%">
          <form onSubmit={submit}>
            <VStack gap={4} hAlign="stretch">
              <VStack gap={1} hAlign="center">
                <Heading level={1}>Matchbox Defender</Heading>
                <Text color="secondary" size="sm">
                  Sign in to the fleet dashboard
                </Text>
              </VStack>
              {error && <Banner status="error" title={error} />}
              <TextInput label="Username" value={username} onChange={setUsername} autoComplete="username" hasAutoFocus isRequired />
              <TextInput label="Password" type="password" value={password} onChange={setPassword} autoComplete="current-password" isRequired />
              <Button label="Sign in" type="submit" variant="primary" isLoading={isBusy} isDisabled={!username || !password} />
            </VStack>
          </form>
        </Card>
      </VStack>
    </Center>
  );
}
