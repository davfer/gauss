/**
 * Server configuration loaded from environment variables.
 * Allows pointing this BFF service to the GAUSS Identity Provider.
 */
export const config = {
  port: parseInt(process.env.PORT || '3000', 10),
  nodeEnv: process.env.NODE_ENV || 'development',
  isProd: process.env.NODE_ENV === 'production',

  // GAUSS Identity Provider Integration
  gauss: {
    // URL pointing to the external GAUSS Identity Provider engine (e.g. Go server)
    providerUrl: process.env.GAUSS_PROVIDER_URL || 'http://127.0.0.1:8080',
    apiKey: process.env.GAUSS_API_KEY || '',
    timeoutMs: parseInt(process.env.GAUSS_TIMEOUT_MS || '5000', 10),
  },

  // Session & Security Settings
  security: {
    cookieName: 'gorfc_session',
    cookieSecret: process.env.COOKIE_SECRET || 'forrellat_dev_secret_key_8849',
    csrfHeader: 'X-CSRF-Token',
  },
}
