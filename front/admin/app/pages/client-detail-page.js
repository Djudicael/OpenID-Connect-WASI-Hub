import { html } from 'lit-html';
import { BaseComponent } from '../core/component.js';
import { getClient, getClientCiba, updateClient, updateClientCiba } from '../services/client-service.js';
import { navigate } from '../core/router.js';
import { showToast } from '../components/ui/toast.js';

const ConfirmDialog = customElements.get('c-modal');

const GRANT_TYPES = [
  { value: 'authorization_code', label: 'Authorization Code', desc: 'Standard web app flow' },
  { value: 'refresh_token', label: 'Refresh Token', desc: 'Long-lived sessions' },
  { value: 'client_credentials', label: 'Client Credentials', desc: 'Server-to-server' },
  { value: 'urn:ietf:params:oauth:grant-type:token-exchange', label: 'Token Exchange (RFC 8693)', desc: 'Delegation (act) and scoped run-grant token exchange' },
  { value: 'urn:ietf:params:oauth:grant-type:jwt-bearer', label: 'JWT Bearer (RFC 7523)', desc: 'Signed assertion grant' },
  { value: 'device_code', label: 'Device Code', desc: 'TVs, IoT, CLI apps' },
  { value: 'urn:openid:params:grant-type:ciba', label: 'CIBA', desc: 'User approval on a separate signed-in device' },
  { value: 'urn:ietf:params:oauth:grant-type:uma-ticket', label: 'UMA Permission Ticket', desc: 'Exchange permission tickets for RPT access tokens' },
  { value: 'authorization_code_oidc', label: 'Auth Code + OIDC', desc: 'With OpenID Connect' },
];

class ClientDetailPage extends BaseComponent {
  constructor() {
    super();
    this._state = {
      client: null,
      savedClient: null,
      jwksText: '',
      savedJwksText: '',
      jwksError: '',
      pemInput: '',
      ciba: null,
      savedCiba: null,
      loading: true,
      saving: false,
      dirty: false,
    };
    this._onBeforeUnload = this._onBeforeUnload.bind(this);
  }

  connectedCallback() {
    super.connectedCallback();
    if (this.params && this.params.id) {
      this._loadClient(this.params.id);
    }
    window.addEventListener('beforeunload', this._onBeforeUnload);
  }

  disconnectedCallback() {
    super.disconnectedCallback();
    window.removeEventListener('beforeunload', this._onBeforeUnload);
  }

  _onBeforeUnload(e) {
    if (this._state.dirty) {
      e.preventDefault();
      e.returnValue = '';
    }
  }

  get _isDirty() {
    const { client, savedClient, ciba, savedCiba } = this._state;
    if (!client || !savedClient) return false;
    return (
      client.name !== savedClient.name ||
      this._arraysDiffer(client.redirect_uris, savedClient.redirect_uris) ||
      this._arraysDiffer(client.allowed_scopes, savedClient.allowed_scopes) ||
      this._arraysDiffer(client.allowed_grant_types, savedClient.allowed_grant_types) ||
      client.pkce_required !== savedClient.pkce_required ||
      client.enabled !== savedClient.enabled ||
      client.subject_type !== savedClient.subject_type ||
      client.sector_identifier_uri !== savedClient.sector_identifier_uri ||
      client.token_endpoint_auth_method !== savedClient.token_endpoint_auth_method ||
      client.jwks_uri !== savedClient.jwks_uri ||
      this._arraysDiffer(client.request_uris, savedClient.request_uris) ||
      client.frontchannel_logout_uri !== savedClient.frontchannel_logout_uri ||
      client.frontchannel_logout_session_required !== savedClient.frontchannel_logout_session_required ||
      client.backchannel_logout_uri !== savedClient.backchannel_logout_uri ||
      client.backchannel_logout_session_required !== savedClient.backchannel_logout_session_required ||
      this._arraysDiffer(client.post_logout_redirect_uris, savedClient.post_logout_redirect_uris) ||
      this._arraysDiffer(client.response_modes, savedClient.response_modes) ||
      client.id_token_encrypted_response_alg !== savedClient.id_token_encrypted_response_alg ||
      client.id_token_encrypted_response_enc !== savedClient.id_token_encrypted_response_enc ||
      client.request_object_encryption_alg !== savedClient.request_object_encryption_alg ||
      client.request_object_encryption_enc !== savedClient.request_object_encryption_enc ||
      (client.tls_client_auth_subject_dn || '') !== (savedClient.tls_client_auth_subject_dn || '') ||
      (client.tls_client_auth_san_dns || '') !== (savedClient.tls_client_auth_san_dns || '') ||
      (client.tls_client_auth_san_uri || '') !== (savedClient.tls_client_auth_san_uri || '') ||
      (client.tls_client_auth_san_ip || '') !== (savedClient.tls_client_auth_san_ip || '') ||
      (client.tls_client_auth_san_email || '') !== (savedClient.tls_client_auth_san_email || '') ||
      Boolean(client.tls_client_certificate_bound_access_tokens) !== Boolean(savedClient.tls_client_certificate_bound_access_tokens) ||
      this._state.jwksText !== this._state.savedJwksText ||
      JSON.stringify(ciba) !== JSON.stringify(savedCiba)
    );
  }

  _arraysDiffer(a, b) {
    const arrA = (a || []).slice().sort();
    const arrB = (b || []).slice().sort();
    if (arrA.length !== arrB.length) return true;
    return arrA.some((v, i) => v !== arrB[i]);
  }

  async _loadClient(id) {
    this.setState({ loading: true });
    try {
      const [client, ciba] = await Promise.all([getClient(id, this.signal), getClientCiba(id, this.signal)]);
      const jwksText = client.jwks ? JSON.stringify(client.jwks, null, 2) : '';
      this.setState({
        client,
        savedClient: structuredClone(client),
        jwksText,
        savedJwksText: jwksText,
        jwksError: '',
        pemInput: '',
        ciba,
        savedCiba: structuredClone(ciba),
        loading: false,
        dirty: false,
      });
    } catch (err) { if (err.name === "AbortError") return;
      showToast('Failed to load client', 'error');
      this.setState({ loading: false });
    }
  }

  async _save() {
    const client = this._state.client;
    if (!client) return;
    let parsedJwks = null;
    const trimmedJwks = (this._state.jwksText || '').trim();
    if (trimmedJwks) {
      try {
        parsedJwks = JSON.parse(trimmedJwks);
        if (!parsedJwks || typeof parsedJwks !== 'object' || !Array.isArray(parsedJwks.keys)) {
          this.setState({ jwksError: 'JWKS must be a JSON object with a "keys" array.' });
          showToast('Invalid JWKS JSON', 'error');
          return;
        }
      } catch {
        this.setState({ jwksError: 'Invalid JSON syntax in JWKS.' });
        showToast('Invalid JWKS JSON', 'error');
        return;
      }
    }
    this.setState({ saving: true, jwksError: '' });
    try {
      await updateClient(client.id, {
        name: client.name,
        redirect_uris: client.redirect_uris,
        allowed_scopes: client.allowed_scopes,
        allowed_grant_types: client.allowed_grant_types,
        pkce_required: client.pkce_required,
        enabled: client.enabled,
        subject_type: client.subject_type,
        sector_identifier_uri: client.sector_identifier_uri,
        token_endpoint_auth_method: client.token_endpoint_auth_method,
        jwks_uri: client.jwks_uri,
        jwks: parsedJwks,
        request_uris: client.request_uris,
        frontchannel_logout_uri: client.frontchannel_logout_uri,
        frontchannel_logout_session_required: client.frontchannel_logout_session_required,
        backchannel_logout_uri: client.backchannel_logout_uri,
        backchannel_logout_session_required: client.backchannel_logout_session_required,
        post_logout_redirect_uris: client.post_logout_redirect_uris,
        response_modes: client.response_modes,
        id_token_encrypted_response_alg: client.id_token_encrypted_response_alg,
        id_token_encrypted_response_enc: client.id_token_encrypted_response_enc,
        request_object_encryption_alg: client.request_object_encryption_alg,
        request_object_encryption_enc: client.request_object_encryption_enc,
        tls_client_auth_subject_dn: client.tls_client_auth_subject_dn || '',
        tls_client_auth_san_dns: client.tls_client_auth_san_dns || '',
        tls_client_auth_san_uri: client.tls_client_auth_san_uri || '',
        tls_client_auth_san_ip: client.tls_client_auth_san_ip || '',
        tls_client_auth_san_email: client.tls_client_auth_san_email || '',
        tls_client_certificate_bound_access_tokens: Boolean(client.tls_client_certificate_bound_access_tokens),
      });
      await updateClientCiba(client.id, this._state.ciba);
      showToast('Client updated', 'success');
      const normalizedJwksText = parsedJwks ? JSON.stringify(parsedJwks, null, 2) : '';
      const updatedClient = { ...client, jwks: parsedJwks };
      this.setState({
        saving: false,
        client: updatedClient,
        savedClient: structuredClone(updatedClient),
        jwksText: normalizedJwksText,
        savedJwksText: normalizedJwksText,
        savedCiba: structuredClone(this._state.ciba),
        dirty: false,
      });
    } catch (err) { if (err.name === "AbortError") return;
      showToast('Failed to update client', 'error');
      this.setState({ saving: false });
    }
  }

  _updateJwksText(value) {
    this.setState({ jwksText: value, jwksError: '', dirty: true });
  }

  async _importPemToJwks() {
    const raw = (this._state.pemInput || '').trim();
    const match = raw.match(/-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/);
    if (!match) {
      showToast('Paste a valid PEM certificate (-----BEGIN CERTIFICATE-----)', 'error');
      return;
    }
    const b64 = match[1].replace(/\s+/g, '');
    let derBytes;
    try {
      const bin = atob(b64);
      derBytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i += 1) {
        derBytes[i] = bin.charCodeAt(i);
      }
    } catch {
      showToast('Invalid Base64 inside PEM certificate', 'error');
      return;
    }

    let x5tS256 = '';
    if (globalThis.crypto && globalThis.crypto.subtle) {
      const digest = await globalThis.crypto.subtle.digest('SHA-256', derBytes);
      const bytes = new Uint8Array(digest);
      let str = '';
      for (let i = 0; i < bytes.length; i += 1) {
        str += String.fromCharCode(bytes[i]);
      }
      x5tS256 = btoa(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    }

    let jwks = { keys: [] };
    const existing = (this._state.jwksText || '').trim();
    if (existing) {
      try {
        const parsed = JSON.parse(existing);
        if (parsed && Array.isArray(parsed.keys)) {
          jwks = parsed;
        }
      } catch {
        showToast('Fix invalid JSON in Inline JWKS before importing a certificate', 'error');
        return;
      }
    }

    const entry = { kty: 'EC', use: 'sig', x5c: [b64] };
    if (x5tS256) {
      entry['x5t#S256'] = x5tS256;
    }
    jwks.keys.push(entry);
    this.setState({
      jwksText: JSON.stringify(jwks, null, 2),
      jwksError: '',
      pemInput: '',
      dirty: true,
    });
    showToast('Certificate added to Inline JWKS — click Save Changes to apply', 'success');
  }

  _updateField(field, value) {
    const client = { ...this._state.client, [field]: value };
    const savedClient = this._state.savedClient;
    const dirty = (
      client.name !== savedClient.name ||
      this._arraysDiffer(client.redirect_uris, savedClient.redirect_uris) ||
      this._arraysDiffer(client.allowed_scopes, savedClient.allowed_scopes) ||
      this._arraysDiffer(client.allowed_grant_types, savedClient.allowed_grant_types) ||
      client.pkce_required !== savedClient.pkce_required ||
      client.enabled !== savedClient.enabled ||
      client.subject_type !== savedClient.subject_type ||
      client.sector_identifier_uri !== savedClient.sector_identifier_uri ||
      client.token_endpoint_auth_method !== savedClient.token_endpoint_auth_method ||
      client.jwks_uri !== savedClient.jwks_uri ||
      this._arraysDiffer(client.request_uris, savedClient.request_uris) ||
      client.frontchannel_logout_uri !== savedClient.frontchannel_logout_uri ||
      client.frontchannel_logout_session_required !== savedClient.frontchannel_logout_session_required ||
      client.backchannel_logout_uri !== savedClient.backchannel_logout_uri ||
      client.backchannel_logout_session_required !== savedClient.backchannel_logout_session_required ||
      this._arraysDiffer(client.post_logout_redirect_uris, savedClient.post_logout_redirect_uris) ||
      this._arraysDiffer(client.response_modes, savedClient.response_modes) ||
      client.id_token_encrypted_response_alg !== savedClient.id_token_encrypted_response_alg ||
      client.id_token_encrypted_response_enc !== savedClient.id_token_encrypted_response_enc ||
      client.request_object_encryption_alg !== savedClient.request_object_encryption_alg ||
      client.request_object_encryption_enc !== savedClient.request_object_encryption_enc ||
      (client.tls_client_auth_subject_dn || '') !== (savedClient.tls_client_auth_subject_dn || '') ||
      (client.tls_client_auth_san_dns || '') !== (savedClient.tls_client_auth_san_dns || '') ||
      (client.tls_client_auth_san_uri || '') !== (savedClient.tls_client_auth_san_uri || '') ||
      (client.tls_client_auth_san_ip || '') !== (savedClient.tls_client_auth_san_ip || '') ||
      (client.tls_client_auth_san_email || '') !== (savedClient.tls_client_auth_san_email || '') ||
      Boolean(client.tls_client_certificate_bound_access_tokens) !== Boolean(savedClient.tls_client_certificate_bound_access_tokens)
    );
    this.setState({ client, dirty });
  }

  _updateCiba(field, value) {
    this.setState({ ciba: { ...this._state.ciba, [field]: value }, dirty: true });
  }

  _updateRedirectUris(value) {
    const uris = value.split('\n').map(s => s.trim()).filter(Boolean);
    this._updateField('redirect_uris', uris);
  }

  _updateCommaField(field, value) {
    const arr = value.split(',').map(s => s.trim()).filter(Boolean);
    this._updateField(field, arr);
  }

  _toggleGrantType(value, checked) {
    const client = this._state.client;
    const arr = [...(client.allowed_grant_types || [])];
    if (checked) { if (!arr.includes(value)) arr.push(value); }
    else { const i = arr.indexOf(value); if (i >= 0) arr.splice(i, 1); }
    this._updateField('allowed_grant_types', arr);
  }

  async _navigateAway(path) {
    if (this._state.dirty) {
      const leave = await ConfirmDialog.confirm('You have unsaved changes. Leave without saving?', 'Unsaved Changes');
      if (!leave) {
        return;
      }
    }
    this.setState({ dirty: false });
    navigate(path);
  }

  async _copyClientId() {
    const clientId = this._state.client?.client_id;
    if (!clientId) return;
    try {
      await navigator.clipboard.writeText(clientId);
      showToast('Client ID copied', 'success');
    } catch {
      showToast('Could not copy Client ID', 'error');
    }
  }

  _mtlsSubjectCount(client) {
    return [
      client.tls_client_auth_subject_dn,
      client.tls_client_auth_san_dns,
      client.tls_client_auth_san_uri,
      client.tls_client_auth_san_ip,
      client.tls_client_auth_san_email,
    ].filter(v => (v || '').trim().length > 0).length;
  }

  _postureBadges(client) {
    const badges = [];
    badges.push(client.enabled
      ? { label: 'Enabled', tone: 'success' }
      : { label: 'Disabled', tone: 'warn' });
    if (client.pkce_required) badges.push({ label: 'PKCE S256', tone: 'info' });
    if (client.token_endpoint_auth_method === 'tls_client_auth' || client.token_endpoint_auth_method === 'self_signed_tls_client_auth') {
      badges.push({ label: `mTLS (${client.token_endpoint_auth_method})`, tone: 'info' });
    } else if (client.token_endpoint_auth_method === 'private_key_jwt') {
      badges.push({ label: 'private_key_jwt', tone: 'info' });
    }
    if (client.tls_client_certificate_bound_access_tokens) {
      badges.push({ label: 'Cert-Bound (x5t#S256)', tone: 'success' });
    }
    if ((client.allowed_grant_types || []).includes('urn:ietf:params:oauth:grant-type:token-exchange')) {
      badges.push({ label: 'Token Exchange', tone: 'info' });
    }
    if (client.subject_type === 'pairwise') {
      badges.push({ label: 'Pairwise sub', tone: 'neutral' });
    }
    if (client.id_token_encrypted_response_alg) {
      badges.push({ label: `JWE (${client.id_token_encrypted_response_alg})`, tone: 'neutral' });
    }
    return badges;
  }

  template() {
    const { client, loading, saving, dirty } = this._state;
    return html`
      <c-page-layout title="Client Details">
        <span class="back-link" @click=${() => this._navigateAway('/clients')}>
          &larr; Back to Clients
        </span>
        ${loading
        ? html`<div style="padding:2rem;text-align:center;color:var(--color-text-muted)">Loading...</div>`
        : client
          ? html`
                <div class="form">
                  <div class="info-row">Internal ID: ${client.id}</div>
                  <div class="posture-badges" aria-label="Client security posture">
                    ${this._postureBadges(client).map(b => html`<span class="posture-badge ${b.tone}">${b.label}</span>`)}
                  </div>

                  <div class="field">
                    <label class="field-label">Name</label>
                    <input class="field-input" type="text" .value=${client.name || ''} @input=${(e) => this._updateField('name', e.target.value)} />
                  </div>

                  <div class="field">
                    <label class="field-label">Client ID</label>
                    <div class="copy-row">
                      <input class="field-input" type="text" .value=${client.client_id || ''} readonly />
                      <c-button variant="secondary" size="sm" @click=${() => this._copyClientId()}>Copy</c-button>
                    </div>
                    <div class="hint">The OAuth2 client_id — cannot be changed after creation</div>
                  </div>

                  <div class="field">
                    <label class="field-label">Client Type</label>
                    <input class="field-input" type="text" .value=${client.client_type || ''} readonly />
                    <div class="hint">Cannot be changed after creation</div>
                  </div>

                  <div class="field">
                    <label class="field-label">Redirect URIs</label>
                    <textarea
                      class="field-textarea"
                      .value=${(client.redirect_uris || []).join('\n')}
                      @input=${(e) => this._updateRedirectUris(e.target.value)}
                    ></textarea>
                    <div class="hint">One URI per line</div>
                  </div>

                  <div class="field">
                    <label class="field-label">Allowed Scopes</label>
                    <input
                      class="field-input"
                      type="text"
                      .value=${(client.allowed_scopes || []).join(', ')}
                      @input=${(e) => this._updateCommaField('allowed_scopes', e.target.value)}
                    />
                    <div class="hint">Comma-separated list of scopes</div>
                  </div>

                  <div class="field">
                    <label class="field-label">Allowed Grant Types</label>
                    <div class="grant-type-list">
                      ${GRANT_TYPES.map(gt => html`
                        <label class="checkbox-row" style="margin-bottom:.25rem">
                          <input type="checkbox" ?checked=${(client.allowed_grant_types || []).includes(gt.value)} @change=${(e) => this._toggleGrantType(gt.value, e.target.checked)} />
                          <span>${gt.label}</span>
                          <span style="font-size:.75rem;color:var(--color-text-muted);margin-left:.25rem">- ${gt.desc}</span>
                        </label>
                      `)}
                    </div>
                    <div class="hint">Select one or more grant types</div>
                  </div>

                  <label class="checkbox-row">
                    <input type="checkbox" ?checked=${client.pkce_required} @change=${(e) => this._updateField('pkce_required', e.target.checked)} />
                    PKCE Required
                  </label>

                  <div class="section">
                    <div class="section-title">OIDC Settings</div>
                    <div class="field">
                      <label class="field-label">Subject Type</label>
                      <select class="field-select" .value=${client.subject_type || 'public'} @change=${(e) => this._updateField('subject_type', e.target.value)}>
                        <option value="public">Public</option>
                        <option value="pairwise">Pairwise</option>
                      </select>
                    </div>
                    <div class="field">
                      <label class="field-label">Sector Identifier URI</label>
                      <input class="field-input" type="url" .value=${client.sector_identifier_uri || ''} @input=${(e) => this._updateField('sector_identifier_uri', e.target.value)} />
                      <div class="hint">Used for pairwise subject identifiers</div>
                    </div>
                    <div class="field">
                      <label class="field-label">Token Endpoint Auth Method</label>
                      <select class="field-select" .value=${client.token_endpoint_auth_method || 'client_secret_basic'} @change=${(e) => this._updateField('token_endpoint_auth_method', e.target.value)}>
                        <option value="client_secret_basic">client_secret_basic</option>
                        <option value="client_secret_post">client_secret_post</option>
                        <option value="client_secret_jwt">client_secret_jwt</option>
                        <option value="private_key_jwt">private_key_jwt</option>
                        <option value="tls_client_auth">tls_client_auth (PKI mTLS — RFC 8705)</option>
                        <option value="self_signed_tls_client_auth">self_signed_tls_client_auth (Self-signed mTLS — RFC 8705)</option>
                        <option value="none">none (public client)</option>
                      </select>
                    </div>
                    <div class="field">
                      <label class="field-label">JWKS URI</label>
                      <input class="field-input" type="url" .value=${client.jwks_uri || ''} @input=${(e) => this._updateField('jwks_uri', e.target.value)} />
                    </div>
                    <div class="field">
                      <label class="field-label">Inline JWKS (JSON)</label>
                      <textarea
                        class="field-textarea"
                        rows="6"
                        placeholder='{"keys": [...]}'
                        .value=${this._state.jwksText || ''}
                        @input=${(e) => this._updateJwksText(e.target.value)}
                      ></textarea>
                      <div class="hint">Used by <code>private_key_jwt</code> and <code>self_signed_tls_client_auth</code>. Leave empty to clear.</div>
                      ${this._state.jwksError ? html`<div role="alert" style="color:var(--color-danger, #dc2626);font-size:.8125rem;margin-top:.25rem">${this._state.jwksError}</div>` : ''}
                    </div>
                    <div class="field">
                      <label class="field-label">Response Modes</label>
                      <input
                        class="field-input"
                        type="text"
                        .value=${(client.response_modes || []).join(', ')}
                        @input=${(e) => this._updateCommaField('response_modes', e.target.value)}
                      />
                      <div class="hint">e.g. query, fragment, form_post</div>
                    </div>
                  </div>

                  <div class="section" data-doc-section="mtls-settings">
                    <div class="section-title">Mutual-TLS (RFC 8705)</div>
                    <p class="hint">Requires reverse-proxy mTLS termination with <code>OIDC_MTLS_TRUST_PROXY_CERT_HEADER=true</code>. For <code>tls_client_auth</code>, configure exactly one subject identifier below; for <code>self_signed_tls_client_auth</code>, register the certificate in the client JWKS (or via <code>jwks_uri</code>).</p>
                    ${client.token_endpoint_auth_method === 'tls_client_auth' && this._mtlsSubjectCount(client) !== 1
                      ? html`<div class="mtls-warning" role="status">PKI Mutual-TLS (<code>tls_client_auth</code>) requires <strong>exactly one</strong> subject identifier below (currently ${this._mtlsSubjectCount(client)} configured).</div>`
                      : ''}
                    <label class="checkbox-row">
                      <input type="checkbox" ?checked=${Boolean(client.tls_client_certificate_bound_access_tokens)} @change=${(e) => this._updateField('tls_client_certificate_bound_access_tokens', e.target.checked)} />
                      Certificate-Bound Access Tokens (<code>cnf.x5t#S256</code>)
                    </label>
                    <div class="field">
                      <label class="field-label">TLS Client Auth Subject DN</label>
                      <input class="field-input" type="text" .value=${client.tls_client_auth_subject_dn || ''} @input=${(e) => this._updateField('tls_client_auth_subject_dn', e.target.value)} placeholder="e.g. CN=billing-service,O=Example Corp" />
                    </div>
                    <div class="field">
                      <label class="field-label">TLS Client Auth SAN DNS</label>
                      <input class="field-input" type="text" .value=${client.tls_client_auth_san_dns || ''} @input=${(e) => this._updateField('tls_client_auth_san_dns', e.target.value)} placeholder="e.g. billing.internal.example.com" />
                    </div>
                    <div class="field">
                      <label class="field-label">TLS Client Auth SAN URI</label>
                      <input class="field-input" type="text" .value=${client.tls_client_auth_san_uri || ''} @input=${(e) => this._updateField('tls_client_auth_san_uri', e.target.value)} placeholder="e.g. spiffe://example.com/ns/prod/sa/billing" />
                    </div>
                    <div class="field">
                      <label class="field-label">TLS Client Auth SAN IP</label>
                      <input class="field-input" type="text" .value=${client.tls_client_auth_san_ip || ''} @input=${(e) => this._updateField('tls_client_auth_san_ip', e.target.value)} placeholder="e.g. 10.0.12.4" />
                    </div>
                    <div class="field">
                      <label class="field-label">TLS Client Auth SAN Email</label>
                      <input class="field-input" type="email" .value=${client.tls_client_auth_san_email || ''} @input=${(e) => this._updateField('tls_client_auth_san_email', e.target.value)} placeholder="e.g. billing-svc@example.com" />
                    </div>
                    <div class="field">
                      <label class="field-label">Import PEM Certificate into Inline JWKS (for <code>self_signed_tls_client_auth</code>)</label>
                      <textarea
                        class="field-textarea"
                        rows="4"
                        placeholder="-----BEGIN CERTIFICATE-----&#10;...&#10;-----END CERTIFICATE-----"
                        .value=${this._state.pemInput || ''}
                        @input=${(e) => this.setState({ pemInput: e.target.value })}
                      ></textarea>
                      <div style="margin-top:.5rem">
                        <c-button variant="secondary" @click=${() => this._importPemToJwks()}>
                          Add Certificate to Inline JWKS
                        </c-button>
                      </div>
                      <div class="hint">Extracts the certificate into <code>x5c</code> (and computes <code>x5t#S256</code>) inside Inline JWKS above.</div>
                    </div>
                  </div>

                  <div class="section">
                    <div class="section-title">Request Objects</div>
                    <div class="field">
                      <label class="field-label">Request URIs</label>
                      <textarea
                        class="field-textarea"
                        .value=${(client.request_uris || []).join('\n')}
                        @input=${(e) => this._updateField('request_uris', e.target.value.split('\n').map(s => s.trim()).filter(Boolean))}
                      ></textarea>
                      <div class="hint">One URI per line</div>
                    </div>
                    <div class="field">
                      <label class="field-label">Request Object Encryption Alg</label>
                      <select class="field-select" .value=${client.request_object_encryption_alg || ''} @change=${(e) => this._updateField('request_object_encryption_alg', e.target.value || null)}>
                        <option value="">None</option>
                        <option value="dir">dir (symmetric — AES-256-GCM)</option>
                        <option value="ML-KEM-768">ML-KEM-768 (post-quantum KEM)</option>
                        <option value="RSA-OAEP-256">RSA-OAEP-256 (classical)</option>
                      </select>
                      <div class="hint">Prefer <code>dir</code> (symmetric AES-256-GCM) or <code>ML-KEM-768</code> for harvest-now/decrypt-later resilience; <code>RSA-OAEP-256</code> is classical RSA key wrapping.</div>
                    </div>
                    <div class="field">
                      <label class="field-label">Request Object Encryption Enc</label>
                      <input class="field-input" type="text" .value=${client.request_object_encryption_enc || ''} @input=${(e) => this._updateField('request_object_encryption_enc', e.target.value || null)} placeholder="e.g. A256GCM" />
                    </div>
                  </div>

                  <div class="section">
                    <div class="section-title">ID Token Encryption</div>
                    <div class="field">
                      <label class="field-label">ID Token Encryption Alg</label>
                      <select class="field-select" .value=${client.id_token_encrypted_response_alg || ''} @change=${(e) => this._updateField('id_token_encrypted_response_alg', e.target.value || null)}>
                        <option value="">None</option>
                        <option value="dir">dir (symmetric — AES-256-GCM)</option>
                        <option value="ML-KEM-768">ML-KEM-768 (post-quantum KEM)</option>
                        <option value="RSA-OAEP-256">RSA-OAEP-256 (classical)</option>
                      </select>
                      <div class="hint">Prefer <code>dir</code> (symmetric AES-256-GCM) or <code>ML-KEM-768</code> for long-lived claim confidentiality; <code>RSA-OAEP-256</code> is classical RSA key wrapping.</div>
                    </div>
                    <div class="field">
                      <label class="field-label">ID Token Encryption Enc</label>
                      <input class="field-input" type="text" .value=${client.id_token_encrypted_response_enc || ''} @input=${(e) => this._updateField('id_token_encrypted_response_enc', e.target.value || null)} placeholder="e.g. A256GCM" />
                    </div>
                  </div>

                  <div class="section">
                    <div class="section-title">Logout</div>
                    <div class="field">
                      <label class="field-label">Front-Channel Logout URI</label>
                      <input class="field-input" type="url" .value=${client.frontchannel_logout_uri || ''} @input=${(e) => this._updateField('frontchannel_logout_uri', e.target.value)} />
                    </div>
                    <label class="checkbox-row">
                      <input type="checkbox" ?checked=${client.frontchannel_logout_session_required} @change=${(e) => this._updateField('frontchannel_logout_session_required', e.target.checked)} />
                      Front-Channel Logout Session Required
                    </label>
                    <div class="field">
                      <label class="field-label">Back-Channel Logout URI</label>
                      <input class="field-input" type="url" .value=${client.backchannel_logout_uri || ''} @input=${(e) => this._updateField('backchannel_logout_uri', e.target.value)} />
                    </div>
                    <label class="checkbox-row">
                      <input type="checkbox" ?checked=${client.backchannel_logout_session_required} @change=${(e) => this._updateField('backchannel_logout_session_required', e.target.checked)} />
                      Back-Channel Logout Session Required
                    </label>
                    <div class="field">
                      <label class="field-label">Post-Logout Redirect URIs</label>
                      <textarea
                        class="field-textarea"
                        .value=${(client.post_logout_redirect_uris || []).join('\n')}
                        @input=${(e) => this._updateField('post_logout_redirect_uris', e.target.value.split('\n').map(s => s.trim()).filter(Boolean))}
                      ></textarea>
                      <div class="hint">One URI per line</div>
                    </div>
                  </div>

                  <div class="section" data-doc-section="ciba-settings">
                    <div class="section-title">Backchannel authentication (CIBA)</div>
                    <p class="hint">Let this application ask a user to approve sign-in from the My Account page.</p>
                    <label class="checkbox-row"><input type="checkbox" ?checked=${this._state.ciba?.enabled} @change=${e => this._updateCiba('enabled', e.target.checked)} /> Enabled</label>
                    ${this._state.ciba?.enabled ? html`
                      <div class="field"><label class="field-label">Delivery mode</label><select class="field-select" .value=${this._state.ciba.delivery_mode || 'poll'} @change=${e => this._updateCiba('delivery_mode', e.target.value)}><option value="poll">Poll</option><option value="ping">Ping</option></select></div>
                      ${this._state.ciba.delivery_mode === 'ping' ? html`<div class="field"><label class="field-label">Notification endpoint</label><input class="field-input" type="url" placeholder="https://app.example.com/ciba/notify" .value=${this._state.ciba.client_notification_endpoint || ''} @input=${e => this._updateCiba('client_notification_endpoint', e.target.value)}><div class="hint">The application receives a notification, then calls the token endpoint.</div></div>` : ''}
                      <div class="field"><label class="field-label">Request lifetime (seconds)</label><input class="field-input" type="number" min="60" max="900" .value=${String(this._state.ciba.request_lifetime_seconds || 300)} @input=${e => this._updateCiba('request_lifetime_seconds', Number(e.target.value))}></div>
                      <div class="field"><label class="field-label">Polling interval (seconds)</label><input class="field-input" type="number" min="2" max="60" .value=${String(this._state.ciba.polling_interval_seconds || 5)} @input=${e => this._updateCiba('polling_interval_seconds', Number(e.target.value))}></div>
                    ` : ''}
                  </div>

                  <label class="checkbox-row">
                    <input type="checkbox" ?checked=${client.enabled} @change=${(e) => this._updateField('enabled', e.target.checked)} />
                    Enabled
                  </label>

                  <div class="actions">
                    <c-button variant="primary" ?disabled=${saving || !dirty} @click=${() => this._save()}>
                      ${saving ? 'Saving...' : 'Save Changes'}${dirty ? html`<span class="dirty-indicator"></span>` : ''}
                    </c-button>
                    <c-button variant="ghost" @click=${() => this._navigateAway('/clients')}>Cancel</c-button>
                  </div>
                </div>
              `
          : html`<div style="padding:2rem;text-align:center;color:var(--color-text-muted)">Client not found.</div>`}
      </c-page-layout>
    `;
  }
}

customElements.define('client-detail-page', ClientDetailPage);
