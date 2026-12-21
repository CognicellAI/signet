import {defineConfig} from 'astro/config';
import react from '@astrojs/react';

export default defineConfig({
  site: 'https://signetlock.dev',
  integrations: [react()],
  trailingSlash: 'always',
});
