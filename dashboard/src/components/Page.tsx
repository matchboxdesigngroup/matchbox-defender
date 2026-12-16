import {useEffect, type ReactNode} from 'react';
import {VStack} from '@astryxdesign/core/VStack';
import {HStack} from '@astryxdesign/core/HStack';
import {Heading} from '@astryxdesign/core/Heading';
import {Banner} from '@astryxdesign/core/Banner';
import {Center} from '@astryxdesign/core/Center';
import {Spinner} from '@astryxdesign/core/Spinner';
import type {ApiError} from '../api';

interface Props {
  title: string;
  actions?: ReactNode;
  children?: ReactNode;
  /** While true and there is nothing to show yet, a spinner stands in. */
  isLoading?: boolean;
  error?: ApiError | null;
  hasData?: boolean;
}

/** Every page: a title row, then its sections; loading and errors in one place. */
export function Page({title, actions, children, isLoading, error, hasData = true}: Props) {
  useEffect(() => {
    document.title = `${title} · Matchbox Defender`;
  }, [title]);
  return (
    <VStack gap={6} maxWidth={1400} width="100%">
      <HStack justify="between" align="center" gap={4} wrap="wrap">
        <Heading level={1}>{title}</Heading>
        {actions}
      </HStack>
      {error && error.status !== 401 && (
        <Banner status="error" title={error.status === 404 ? 'Not found' : 'Could not load this page'} description={error.message} />
      )}
      {isLoading && !hasData ? (
        <Center padding={10}>
          <Spinner size="lg" />
        </Center>
      ) : (
        hasData && !error && children
      )}
    </VStack>
  );
}

/** A titled region of a page. */
export function PageSection({title, actions, children}: {title: ReactNode; actions?: ReactNode; children: ReactNode}) {
  return (
    <VStack gap={3}>
      <HStack justify="between" align="center" gap={3} wrap="wrap">
        <Heading level={2}>{title}</Heading>
        {actions}
      </HStack>
      {children}
    </VStack>
  );
}
