import {defineConfig} from 'astro/config';
import react from '@astrojs/react';

export default defineConfig({
  site: process.env.VERCEL_URL ? 'https://' + process.env.VERCEL_URL : 'https://signetlock.vercel.app',
  integrations: [react()],
  trailingSlash: 'always',
});
