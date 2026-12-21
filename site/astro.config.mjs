import {defineConfig} from 'astro/config';
import react from '@astrojs/react';

export default defineConfig({
  site: 'https://signetlock.vercel.app',
  integrations: [react()],
  trailingSlash: 'always',
});
