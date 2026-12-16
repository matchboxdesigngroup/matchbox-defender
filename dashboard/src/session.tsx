import {createContext, useContext} from 'react';

export interface Session {
  username: string;
  csrf: string;
}

export const SessionContext = createContext<{
  session: Session | null;
  signOut: () => Promise<void>;
}>({session: null, signOut: async () => {}});

export const useSession = () => useContext(SessionContext);
