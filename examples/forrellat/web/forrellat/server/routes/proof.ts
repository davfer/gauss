import { Router, type Request, type Response } from 'express'
import { gaussClient } from '../gaussClient'
import { config } from '../config'
import type { LoginProofPayload } from '../../src/types/auth'

export const proofRouter = Router()

/**
 * POST /api/proof
 * Unified proof submission endpoint protected by Anti-CSRF and HttpOnly cookies.
 */
proofRouter.post('/proof', async (req: Request, res: Response): Promise<void> => {
  // 1. Anti-CSRF token verification
  const csrfToken = req.headers['x-csrf-token'] as string | undefined
  if (!csrfToken) {
    res.status(403).json({
      error: {
        code: 'CSRF_MISSING',
        message: 'Forbidden: Missing anti-CSRF token header (X-CSRF-Token).',
      },
    })
    return
  }

  try {
    const payload = req.body as LoginProofPayload

    // Authenticate against GAUSS engine via the client adapter
    const result = await gaussClient.authenticate(payload)

    // Set secure HttpOnly session cookie
    res.cookie(config.security.cookieName, result.identId, {
      httpOnly: true,
      secure: config.isProd,
      sameSite: 'lax',
      maxAge: 3600 * 1000,
      path: '/',
    })

    res.json(result)
  } catch (err: any) {
    const status = err.status || 400
    res.status(status).json({
      error: {
        code: err.code || 'AUTH_ERROR',
        message: err.message || 'Authentication error',
      },
    })
  }
})
