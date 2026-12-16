import {useCallback, useEffect, useMemo, useState} from 'react';
import {Navigate, Route, Routes, useLocation, useNavigate} from 'react-router';
import {Center} from '@astryxdesign/core/Center';
import {Spinner} from '@astryxdesign/core/Spinner';
import {api, ApiError, setCsrf, setUnauthorizedHandler} from './api';
import {SessionContext, type Session} from './session';
import {Shell} from './components/Shell';
import {AfterLogin, LoginPage} from './pages/Login';
import {OverviewPage} from './pages/Overview';
import {AgentsPage} from './pages/Agents';
import {AgentDetailPage} from './pages/AgentDetail';
import {AgentConfigPage} from './pages/AgentConfig';
import {EventsPage} from './pages/Events';
import {EventDetailPage} from './pages/EventDetail';
import {ConfigPage} from './pages/Config';
import {ConfigVersionPage} from './pages/ConfigVersion';
import {FleetPage} from './pages/Fleet';
import {AuditPage} from './pages/Audit';
import {NotFoundPage} from './pages/NotFound';

type Status = 'checking' | 'in' | 'out';

export function App() {
  const [session, setSession] = useState<Session | null>(null);
  const [status, setStatus] = useState<Status>('checking');
  const navigate = useNavigate();
  const location = useLocation();

  const accept = useCallback((s: Session | null) => {
    setCsrf(s?.csrf ?? null);
    setSession(s);
    setStatus(s ? 'in' : 'out');
  }, []);

  useEffect(() => {
    setUnauthorizedHandler(() => accept(null));
    api
      .get<Session>('/session')
      .then(accept)
      .catch(() => accept(null));
  }, [accept]);

  // Throws (and stays signed in) if the server did not end the session, so
  // the screen never says signed out while the cookie still works.
  const signOut = useCallback(async () => {
    try {
      await api.post('/logout');
    } catch (e) {
      if (!(e instanceof ApiError && e.status === 401)) throw e;
    }
    accept(null);
    navigate('/login');
  }, [accept, navigate]);

  const ctx = useMemo(() => ({session, signOut}), [session, signOut]);

  if (status === 'checking') {
    return (
      <Center axis="both" padding={10}>
        <Spinner size="lg" />
      </Center>
    );
  }

  if (status === 'out') {
    const next = location.pathname === '/login' ? '' : location.pathname + location.search;
    return (
      <Routes>
        <Route path="/login" element={<LoginPage onSignedIn={accept} />} />
        <Route
          path="*"
          element={<Navigate to={'/login' + (next ? '?next=' + encodeURIComponent(next) : '')} replace />}
        />
      </Routes>
    );
  }

  return (
    <SessionContext.Provider value={ctx}>
      <Shell>
        <Routes>
          <Route path="/" element={<OverviewPage />} />
          <Route path="/login" element={<AfterLogin />} />
          <Route path="/agents" element={<AgentsPage />} />
          <Route path="/agents/:id" element={<AgentDetailPage />} />
          <Route path="/agents/:id/config" element={<AgentConfigPage />} />
          <Route path="/events" element={<EventsPage />} />
          <Route path="/events/:id" element={<EventDetailPage />} />
          <Route path="/config" element={<ConfigPage />} />
          <Route path="/config/versions/:id" element={<ConfigVersionPage />} />
          <Route path="/fleet" element={<FleetPage />} />
          <Route path="/audit" element={<AuditPage />} />
          <Route path="*" element={<NotFoundPage />} />
        </Routes>
      </Shell>
    </SessionContext.Provider>
  );
}
