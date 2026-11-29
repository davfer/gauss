import { renderToString } from '@vue/server-renderer'
import { createApp } from './entry-client'
import { setServerBootstrap, type BffBootstrapData } from './security/bffContext'

/**
 * Server-side render function called by the Node.js BFF to generate markup.
 * Accepts the pre-seeded bootstrap data (identId, required_proofs, client, CSRF)
 * so that initial proof step components (e.g. UsernameStep) are rendered directly into HTML.
 */
export async function render(bootstrap?: BffBootstrapData) {
  setServerBootstrap(bootstrap || null)

  const { app } = createApp()
  const ctx = {}
  const appHtml = await renderToString(app, ctx)

  setServerBootstrap(null)

  return { appHtml }
}
