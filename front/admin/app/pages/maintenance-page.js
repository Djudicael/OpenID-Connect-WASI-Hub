import { html } from 'lit-html';
import { BaseComponent } from '../core/component.js';
import { post } from '../core/http.js';
import { showToast } from '../components/ui/toast.js';
import { handleApiError } from '../utils/error-handler.js';

const ConfirmDialog = customElements.get('c-modal');

const CLEANUP_LABELS = {
  sessions_deleted: 'Expired sessions',
  password_reset_deleted: 'Password reset tokens',
  email_verification_deleted: 'Email verification tokens',
  account_recovery_deleted: 'Account recovery tokens',
  device_codes_deleted: 'Device authorization codes',
  ciba_requests_deleted: 'CIBA backchannel requests',
  auth_codes_deleted: 'Authorization codes',
  par_deleted: 'Pushed authorization requests (PAR)',
  authorization_grants_deleted: 'Authorization grants & tickets',
  saml_entries_deleted: 'SAML relay & replay entries',
  dpop_replays_deleted: 'DPoP replay nonces',
  mfa_ceremonies_deleted: 'MFA ceremonies',
  required_action_sessions_deleted: 'Required action sessions',
  social_login_states_deleted: 'Social login states',
};

function formatCleanupLabel(key) {
  if (CLEANUP_LABELS[key]) return CLEANUP_LABELS[key];
  return key.replace(/_deleted$/, '').replace(/_/g, ' ').replace(/^\w/, c => c.toUpperCase());
}

class MaintenancePage extends BaseComponent {
  constructor() {
    super();
    this._state = {
      running: false,
      lastRun: null,
      results: null,
    };
  }

  async _runCleanup() {
    const confirmed = await ConfirmDialog.confirm('This will permanently delete all expired tokens, sessions, ceremonies, and ephemeral states. Continue?', 'Run Cleanup');
    if (!confirmed) return;

    this.setState({ running: true, results: null });
    try {
      const data = await post('/api/maintenance/cleanup', {}, this.signal);
      this.setState({
        running: false,
        lastRun: new Date().toISOString(),
        results: data,
      });
      showToast('Cleanup completed', 'success');
    } catch (err) {
      if (err.name === 'AbortError') return;
      handleApiError(err, 'Failed to run cleanup');
      this.setState({ running: false });
    }
  }

  template() {
    const { running, lastRun, results } = this._state;
    const entries = results ? Object.entries(results).filter(([, count]) => typeof count === 'number') : [];
    const totalRemoved = entries.reduce((sum, [, count]) => sum + count, 0);

    return html`
      <c-page-layout title="Maintenance">
        <div class="card">
          <div class="card-title">Expired State &amp; Token Cleanup</div>
          <div class="card-desc">
            Remove expired records in bounded batches across all ephemeral tables:
            sessions, password reset, email verification and recovery tokens, authorization codes,
            device codes, PAR requests, CIBA requests, authorization grants, SAML state,
            DPoP replay entries, MFA ceremonies, required action sessions, and social login states.
          </div>
          <c-button variant="primary" ?disabled=${running} @click=${() => this._runCleanup()}>
            ${running ? 'Running...' : 'Run Cleanup Now'}
          </c-button>
          ${lastRun ? html`<div class="last-run" role="status">Last run: ${new Date(lastRun).toLocaleString()}</div>` : ''}
        </div>

        ${results ? html`
          <div class="card">
            <div class="results-summary">
              <div class="card-title" style="margin:0">Cleanup Results</div>
              <span class="posture-badge ${totalRemoved > 0 ? 'info' : 'neutral'}">${totalRemoved} record${totalRemoved === 1 ? '' : 's'} removed</span>
            </div>
            <div class="results-grid">
              ${entries.map(([table, count]) => html`
                <div class="result-item">
                  <span>${formatCleanupLabel(table)}</span>
                  <span class="result-count">${count}</span>
                </div>
              `)}
            </div>
          </div>
        ` : ''}
      </c-page-layout>
    `;
  }
}

customElements.define('maintenance-page', MaintenancePage);
