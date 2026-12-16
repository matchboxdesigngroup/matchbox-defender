import {useToast} from '@astryxdesign/core/Toast';
import type {ReactNode} from 'react';
import {useLocation} from 'react-router';
import {AppShell} from '@astryxdesign/core/AppShell';
import {TopNav, TopNavHeading, TopNavItem} from '@astryxdesign/core/TopNav';
import {HStack} from '@astryxdesign/core/HStack';
import {Text} from '@astryxdesign/core/Text';
import {Button} from '@astryxdesign/core/Button';
import {useSession} from '../session';

export const NAV: [string, string][] = [
  ['/', 'Overview'],
  ['/agents', 'Agents'],
  ['/events', 'Events'],
  ['/config', 'Config'],
  ['/fleet', 'Fleet blocks'],
  ['/audit', 'Audit'],
];

function isActive(current: string, path: string) {
  if (path === '/') return current === '/';
  // An agent's config page belongs to Config, not Agents.
  if (path === '/agents' && /^\/agents\/\d+\/config/.test(current)) return false;
  if (path === '/config' && /^\/agents\/\d+\/config/.test(current)) return true;
  return current === path || current.startsWith(path + '/');
}

export function Shell({children}: {children: ReactNode}) {
  const {session, signOut} = useSession();
  const showToast = useToast();
  const {pathname} = useLocation();
  return (
    <AppShell
      variant="surface"
      height="auto"
      contentPadding={6}
      topNav={
        <TopNav
          label="Dashboard navigation"
          heading={<TopNavHeading heading="Matchbox Defender" headingHref="/" />}
          startContent={NAV.map(([path, label]) => (
            <TopNavItem key={path} label={label} href={path} isSelected={isActive(pathname, path)} />
          ))}
          endContent={
            <HStack gap={2} align="center">
              <Text color="secondary">{session?.username}</Text>
              <Button label="Sign out" variant="ghost" size="sm" onClick={() =>
                  signOut().catch(() => showToast({body: 'Could not sign out. Try again.', type: 'error'}))
                } />
            </HStack>
          }
        />
      }>
      {children}
    </AppShell>
  );
}
