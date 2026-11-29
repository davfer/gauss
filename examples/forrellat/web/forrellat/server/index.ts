import { createServer } from './server'
import { config } from './config'

async function bootstrap() {
  const { app } = await createServer()

  app.listen(config.port, () => {
    console.log(`[Forrellat BFF] Server listening on http://localhost:${config.port}`)
    console.log(`[Forrellat BFF] Mode: ${config.nodeEnv}`)
    console.log(`[Forrellat BFF] Gauss Provider URL: ${config.gauss.providerUrl}`)
  })
}

bootstrap().catch((err) => {
  console.error('[Forrellat BFF] Failed to start server:', err)
  process.exit(1)
})
