import { defineConfig } from 'cf/config';

// The site deploys as an assets-only Worker (`cf deploy dist/client`), so this
// config declares no entrypoint; cf rejects a directory deploy that has one.
// `npm run build` copies the built assets to dist/client because cf also
// rejects a directory inside .cloudflare/output, which deploys replace.
export default defineConfig({
  worker: {
    name: 'pinprick',
    compatibilityDate: '2026-04-01',
    compatibilityFlags: ['nodejs_compat'],
    // The pinprick.rs custom domain is attached out-of-band. Without
    // `domains`, workers.dev would default to on.
    workersDev: false,
    previewUrls: false,
  },
});
