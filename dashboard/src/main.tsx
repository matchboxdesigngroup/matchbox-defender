import '@astryxdesign/core/reset.css';
import '@astryxdesign/core/astryx.css';
import './app.css';

import {StrictMode} from 'react';
import {createRoot} from 'react-dom/client';
import {BrowserRouter} from 'react-router';
import {Theme} from '@astryxdesign/core/theme';
import {LinkProvider} from '@astryxdesign/core/Link';
import {defenderTheme} from './theme';
import {RouterLink} from './components/RouterLink';
import {App} from './App';

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <BrowserRouter>
      <Theme theme={defenderTheme}>
        <LinkProvider component={RouterLink}>
          <App />
        </LinkProvider>
      </Theme>
    </BrowserRouter>
  </StrictMode>,
);
