import { html } from 'lit-html';
import { BaseComponent } from '../../core/component.js';
import { authService } from '../../auth/auth-service.js';

const adminLinks = [
  { path: '/', label: 'Dashboard' },
  { path: '/users', label: 'Users' },
  { path: '/roles', label: 'Roles' },
  { path: '/groups', label: 'Groups' },
  { path: '/organizations', label: 'Organizations' },
  { path: '/clients', label: 'Clients' },
  { path: '/client-policies', label: 'Client Policies' },
  { path: '/workflows', label: 'Workflows' },
  { path: '/saml-clients', label: 'SAML Clients' },
  { path: '/realms', label: 'Realms' },
  { path: '/identity-providers', label: 'Identity Providers' },
  { path: '/user-federation', label: 'User Federation' },
  { path: '/password-policies', label: 'Password Policies' },
  { path: '/sessions', label: 'Sessions' },
  { path: '/api-keys', label: 'API Keys' },
  { path: '/scopes', label: 'Scopes' },
  { path: '/authorization-services', label: 'Authorization Services' },
  { path: '/audit', label: 'Audit' },
  { path: '/maintenance', label: 'Maintenance' },
];

const accountLinks = [
  { path: '/account', label: 'My Account' },
  { path: '/security', label: 'Sign-in Security' },
];

class Sidebar extends BaseComponent {
  constructor() {
    super();
    this._state = { currentPath: window.location.pathname };
  }

  connectedCallback() {
    super.connectedCallback();
    this._onPopState = () => this.setState({ currentPath: window.location.pathname });
    window.addEventListener('popstate', this._onPopState);
    window.addEventListener('navigate', this._onPopState);
  }

  disconnectedCallback() {
    super.disconnectedCallback();
    window.removeEventListener('popstate', this._onPopState);
    window.removeEventListener('navigate', this._onPopState);
  }

  _navigate(e, path) {
    e.preventDefault();
    window.history.pushState({}, '', path);
    window.dispatchEvent(new Event('navigate'));
  }

  template() {
    const current = this._state.currentPath;
    const links = authService.hasAdminAccess() ? [...accountLinks, ...adminLinks] : accountLinks;
    return html`
      <nav class="sidebar" aria-label="Admin navigation">
        <div class="sidebar-brand">OIDC Hub</div>
        <ul class="sidebar-nav">
          ${links.map(link => {
            const isActive = link.path === current || (link.path !== '/' && current.startsWith(link.path));
            return html`
              <li>
                <a
                  href=${link.path}
                  class=${isActive ? 'active' : ''}
                  aria-current=${isActive ? 'page' : 'false'}
                  @click=${(e) => this._navigate(e, link.path)}
                >${link.label}</a>
              </li>
            `;
          })}
        </ul>
      </nav>
    `;
  }
}

customElements.define('c-sidebar', Sidebar);
