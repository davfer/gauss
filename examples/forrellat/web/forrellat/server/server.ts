import fs from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import express, { type Request, type Response, type NextFunction } from 'express'
import cookieParser from 'cookie-parser'
import { config } from './config'
import { proofRouter } from './routes/proof'
import { gaussClient } from './gaussClient'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const root = path.resolve(__dirname, '..')

export async function createServer() {
  const app = express()

  app.use(express.json())
  app.use(cookieParser(config.security.cookieSecret))

  // Mount BFF API routes under /api (e.g. POST /api/proof)
  app.use('/api', proofRouter)

  let vite: any = null

  if (!config.isProd) {
    // Development mode: use Vite dev server in middleware mode
    const { createServer: createViteServer } = await import('vite')
    vite = await createViteServer({
      root,
      server: { middlewareMode: true },
      appType: 'custom',
    })
    app.use(vite.middlewares)
  } else {
    // Production mode: serve client assets with compression and caching
    const sirv = (await import('sirv')).default
    app.use(sirv(path.resolve(root, 'dist/client'), { extensions: [] }))
  }

  // Handle all HTML/SSR requests
  app.use(async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    const url = req.originalUrl

    try {
      let template: string
      let render: () => Promise<{ appHtml: string }>

      // 1. Resolve active CSRF token (generate unique token per session/request)
      const csrfToken = req.cookies?.csrf_token || `csrf_${Math.random().toString(36).slice(2)}${Date.now().toString(36)}`
      res.cookie('csrf_token', csrfToken, {
        httpOnly: false, // readable as fallback, but primary is meta tag
        secure: config.isProd,
        sameSite: 'lax',
        path: '/',
      })

      // 2. Initialize or Resume authentication flow via GAUSS
      const existingIdentId = req.cookies?.[config.security.cookieName]
      let initialAuth: any

      if (existingIdentId) {
        // Resume active session
        initialAuth = await gaussClient.resume(existingIdentId)
      } else {
        // No flow/identId present: trigger rpc Init(InitRequest)
        initialAuth = await gaussClient.init({
          flowId: (req.query.flow_id as string) || (req.query.login_challenge as string) || '',
          clientId: (req.query.client_id as string) || '',
          loginHint: (req.query.login_hint as string) || '',
          prompt: (req.query.prompt as string) || '',
          parameters: Object.fromEntries(
            Object.entries(req.query).map(([k, v]) => [k, String(v)])
          ),
        })

        // Set session cookie for the newly initialized flow
        if (initialAuth?.identId) {
          res.cookie(config.security.cookieName, initialAuth.identId, {
            httpOnly: true,
            secure: config.isProd,
            sameSite: 'lax',
            maxAge: 3600 * 1000,
            path: '/',
          })
        }
      }

      const bootstrapData = {
        csrfToken,
        path: req.path,
        url: req.originalUrl,
        identId: initialAuth.identId,
        client: {
          clientId: 'client_cloud_console',
          clientName: 'Forrellat Identity Hub (Vue SSR)',
          logoUrl: 'https://images.unsplash.com/photo-1618005182384-a83a8bd57fbe?w=100&auto=format&fit=crop&q=60',
          policyUri: 'https://example.com/privacy',
          tosUri: 'https://example.com/terms',
          verified: true,
        },
        required_proofs: initialAuth.required_proofs,
      }

      if (!config.isProd && vite) {
        // Read index.html from source
        template = await fs.readFile(path.resolve(root, 'index.html'), 'utf-8')
        // Apply Vite HTML transforms (e.g. inject dev scripts and HMR)
        template = await vite.transformIndexHtml(url, template)
        // Load server entry point using Vite's SSR loader
        const entryServer = await vite.ssrLoadModule('/src/entry-server.ts')
        render = entryServer.render
      } else {
        // Production: read compiled template and import compiled server bundle
        template = await fs.readFile(path.resolve(root, 'dist/client/index.html'), 'utf-8')
        // @ts-ignore
        const entryServer = await import(path.resolve(root, 'dist/server/entry-server.js'))
        render = entryServer.render
      }

      // 3. Render the Vue app to HTML string using @vue/server-renderer
      const { appHtml } = await render(bootstrapData)

      // 4. Inject rendered app markup and SSR bootstrap tokens
      const html = template
        .replace('<!--ssr-outlet-->', appHtml)
        .replace('{{ .CSRFToken }}', csrfToken)
        .replace('{{ .BffBootstrapJSON }}', JSON.stringify(bootstrapData))

      res.status(200).set({ 'Content-Type': 'text/html' }).end(html)
    } catch (e: any) {
      if (!config.isProd && vite) {
        vite.ssrFixStacktrace(e)
      }
      console.error('[SSR Error]', e)
      next(e)
    }
  })

  return { app }
}
