import {defineTheme} from '@astryxdesign/core/theme';
import {themes, defaultThemeSlug} from './astryx-themes';

// Astryx's neutral theme with one change: links are blue, so the many links
// in tables (agents, sites, event filters) read as links. Buttons and the
// rest of the palette stay neutral.
export const defenderTheme = defineTheme({
  name: 'defender',
  extends: themes[defaultThemeSlug],
  tokens: {
    '--color-text-accent': ['#0b5cd5', '#7ab7ff'],
  },
});
