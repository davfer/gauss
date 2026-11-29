import { createSSRApp } from 'vue'
import { VueQueryPlugin } from '@tanstack/vue-query'
import App from './App.vue'
import './style.css'

/**
 * Universal app creator supporting both SSR rendering and client hydration.
 */
export function createApp() {
  const app = createSSRApp(App)

  app.use(VueQueryPlugin, {
    queryClientConfig: {
      defaultOptions: {
        queries: {
          refetchOnWindowFocus: false,
          retry: 1,
        },
      },
    },
  })

  return { app }
}

// Client-side hydration
if (typeof window !== 'undefined') {
  const { app } = createApp()
  app.mount('#app')
}
