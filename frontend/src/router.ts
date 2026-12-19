import { createRouter, createWebHistory } from 'vue-router'
import { loadSession, session } from './session'

export const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: '/login', component: () => import('./views/LoginView.vue'), meta: { public: true } },
    { path: '/', component: () => import('./views/OverviewView.vue') },
    { path: '/websites', component: () => import('./views/WebsitesView.vue') },
    { path: '/websites/new', component: () => import('./views/SiteWizardView.vue') },
    { path: '/websites/:host', component: () => import('./views/SiteEditorView.vue'), props: true },
    { path: '/routes', component: () => import('./views/RoutesView.vue') },
    { path: '/upstreams', component: () => import('./views/UpstreamsView.vue') },
    { path: '/import', component: () => import('./views/ImportView.vue') },
    { path: '/certificates', component: () => import('./views/CertificatesView.vue') },
    { path: '/changes', component: () => import('./views/ChangesView.vue') },
    { path: '/changes/:id', component: () => import('./views/ChangeDetailView.vue'), props: true },
    { path: '/swarm', component: () => import('./views/SwarmView.vue') },
    { path: '/security', component: () => import('./views/SecurityView.vue') },
    { path: '/incidents', component: () => import('./views/IncidentsView.vue') },
    { path: '/incidents/:id', component: () => import('./views/IncidentDetailView.vue'), props: true },
    { path: '/settings', component: () => import('./views/SettingsView.vue') },
    { path: '/:pathMatch(.*)*', redirect: '/' },
  ],
})

router.beforeEach(async (to) => {
  if (!session.loaded) await loadSession()
  if (!to.meta.public && !session.me) return { path: '/login', query: { next: to.fullPath } }
  return true
})

window.addEventListener('rustgate:unauthorized', () => {
  if (session.me) {
    session.me = null
    void router.push('/login')
  }
})
