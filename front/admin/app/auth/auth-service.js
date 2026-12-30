/**
 * OIDC Auth Service — Authorization Code + PKCE.
 * Uses sessionStorage + in-memory storage instead of localStorage
 * to reduce XSS token extraction risk.
 */

const STORAGE_KEY = 'oidc_tokens';
const STATE_KEY = 'oidc_state';
const NONCE_KEY = 'oidc_nonce';
const VERIFIER_KEY = 'oidc_code_verifier';

class AuthService {
  constructor() {
    this.config = {
      authority: '/oidc',
      client_id: 'admin-ui',
      redirect_uri: `${typeof window !== 'undefined' ? window.location.origin : ''}/callback`,
      response_type: 'code',
      scope: 'openid profile email admin',
    };
    this._memoryTokens = null;
    this._refreshPromise = null;
    this._loadTokens();
  }

  _loadTokens() {
    try {
      // Prefer in-memory, fall back to sessionStorage
      if (this._memoryTokens) {
        this.tokens = this._memoryTokens;
      } else {
        const raw = sessionStorage.getItem(STORAGE_KEY);
        if (raw) {
          this.tokens = JSON.parse(raw);
          this._memoryTokens = this.tokens;
        }
      }
    } catch {
      this.tokens = null;
      this._memoryTokens = null;
    }
  }

  _saveTokens() {
    if (this.tokens) {
      this._memoryTokens = this.tokens;
      sessionStorage.setItem(STORAGE_KEY, JSON.stringify(this.tokens));
    } else {
      this._memoryTokens = null;
      sessionStorage.removeItem(STORAGE_KEY);
    }
  }

  isAuthenticated() {
    return Boolean(this.tokens && this.tokens.expires_at > Date.now());
  }

  hasRefreshableSession() {
    return Boolean(this.tokens && (this.tokens.expires_at > Date.now() || this.tokens.refresh_token));
  }

  clearSession() {
    this.tokens = null;
    this._memoryTokens = null;
    this._refreshPromise = null;
    sessionStorage.removeItem(STORAGE_KEY);
    sessionStorage.removeItem(STATE_KEY);
    sessionStorage.removeItem(NONCE_KEY);
    sessionStorage.removeItem(VERIFIER_KEY);
  }

  _decodeBase64Url(value) {
    const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
    const paddingLength = (4 - (normalized.length % 4)) % 4;
    const padded = normalized + '='.repeat(paddingLength);
    const binary = atob(padded);
    const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
    return new TextDecoder().decode(bytes);
  }

  _parseJwtClaims(token) {
    if (!token) return null;
    const parts = token.split('.');
    if (parts.length !== 3 || !parts[1]) return null;
    try {
      return JSON.parse(this._decodeBase64Url(parts[1]));
    } catch {
      return null;
    }
  }

  getIdTokenClaims() {
    return this._parseJwtClaims(this.tokens?.id_token);
  }

  getAccessTokenClaims() {
    return this._parseJwtClaims(this.tokens?.access_token);
  }

  hasValidSession() {
    if (!this.isAuthenticated()) return false;
    const idClaims = this.getIdTokenClaims();
    if (!idClaims) return false;
    if (idClaims.exp && idClaims.exp * 1000 < Date.now()) return false;
    if (idClaims.nbf && idClaims.nbf * 1000 > Date.now()) return false;
    return true;
  }

  hasAdminAccess() {
    return this.tokens?.administration_access === true;
  }

  setAdministrationAccess(value) {
    if (!this.tokens) return;
    this.tokens.administration_access = value === true;
    this._saveTokens();
  }

  async _loadAdministrationAccess(token = this.tokens?.access_token) {
    if (!token) return false;
    const response = await fetch('/oidc/account', {
      headers: { Authorization: `Bearer ${token}` },
      credentials: 'same-origin',
    });
    if (!response.ok) throw new Error('Could not load account access');
    const account = await response.json();
    this.setAdministrationAccess(account.administration_access);
    return account.administration_access === true;
  }

  async getAccessToken() {
    if (!this.tokens) return null;
    const remainingMs = this.tokens.expires_at - Date.now();
    if (remainingMs < 60000) {
      if (this.tokens.refresh_token) {
        await this._refresh();
      } else if (remainingMs <= 0) {
        this.clearSession();
        return null;
      }
    }
    if (!this.tokens || this.tokens.expires_at <= Date.now()) {
      return null;
    }
    return this.tokens.access_token;
  }

  async loginWithPassword(email, password, realm, mfa = null, context = {}) {
    const body = {
      email, password,
      client_id: context.client_id || this.config.client_id,
      requested_scopes: context.requested_scopes || [],
      requested_acr_values: context.requested_acr_values || [],
    };
    if (realm && realm !== 'master') {
      body.realm = realm;
    }
    if (mfa) Object.assign(body, mfa);
    const response = await fetch(`${this.config.authority}/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });

    if (!response.ok) {
      const body = await response.json().catch(() => ({}));
      throw new Error(body.error_description || body.error || `Login failed: ${response.status}`);
    }

    const data = await response.json();
    if (data.mfa_required || data.required_actions_pending) return data;
    this.tokens = {
      access_token: data.access_token,
      refresh_token: data.refresh_token,
      id_token: data.id_token,
      expires_in: data.expires_in,
      expires_at: Date.now() + data.expires_in * 1000,
    };
    this._saveTokens();
    await this._loadAdministrationAccess(data.access_token);

    return data;
  }

  async requiredAction(path, payload) {
    const response = await fetch(`${this.config.authority}/required-actions/${path}`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.error_description || data.error || 'Could not complete the required action');
    return data;
  }

  async mfaEnrollment(path, actionToken, payload = null) {
    const response = await fetch(`${this.config.authority}/account/mfa/${path}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${actionToken}` },
      ...(payload ? { body: JSON.stringify(payload) } : {}),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(data.error_description || data.error || 'Could not configure MFA');
    return data;
  }

  async refreshSession() {
    if (!this.tokens?.refresh_token) return false;
    try {
      await this._refresh();
      return this.isAuthenticated();
    } catch {
      return false;
    }
  }

  async login() {
    const state = this._randomString(32);
    const nonce = this._randomString(32);
    const { verifier, challenge } = await this._generatePKCE();
    sessionStorage.setItem(STATE_KEY, state);
    sessionStorage.setItem(NONCE_KEY, nonce);
    sessionStorage.setItem(VERIFIER_KEY, verifier);

    const url = new URL(`${this.config.authority}/authorize`, window.location.origin);
    url.searchParams.set('client_id', this.config.client_id);
    url.searchParams.set('redirect_uri', this.config.redirect_uri);
    url.searchParams.set('response_type', this.config.response_type);
    url.searchParams.set('scope', this.config.scope);
    url.searchParams.set('state', state);
    url.searchParams.set('nonce', nonce);
    url.searchParams.set('code_challenge', challenge);
    url.searchParams.set('code_challenge_method', 'S256');

    window.location.href = url.toString();
  }

  async handleCallback() {
    const params = new URLSearchParams(window.location.search);
    const code = params.get('code');
    const state = params.get('state');
    const callbackIss = params.get('iss');
    const error = params.get('error');

    if (error) {
      throw new Error(`OIDC error: ${error}`);
    }

    if (!code || !state) {
      throw new Error('Missing code or state parameter');
    }

    const savedState = sessionStorage.getItem(STATE_KEY);
    if (state !== savedState) {
      throw new Error('Invalid state parameter');
    }

    const verifier = sessionStorage.getItem(VERIFIER_KEY);
    if (!verifier) {
      throw new Error('Missing code verifier');
    }
    const savedNonce = sessionStorage.getItem(NONCE_KEY);

    const response = await fetch(`${this.config.authority}/token`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: this.config.redirect_uri,
        client_id: this.config.client_id,
        code_verifier: verifier,
      }),
    });

    if (!response.ok) {
      const body = await response.text();
      throw new Error(`Token exchange failed: ${response.status} ${body}`);
    }

    const tokens = await response.json();
    const idClaims = this._parseJwtClaims(tokens.id_token);
    if (idClaims) {
      if (savedNonce && idClaims.nonce !== savedNonce) {
        throw new Error('Invalid ID token nonce');
      }
      if (callbackIss && idClaims.iss && callbackIss !== idClaims.iss) {
        throw new Error('Mismatched authorization issuer (RFC 9207)');
      }
      const aud = Array.isArray(idClaims.aud) ? idClaims.aud : [idClaims.aud];
      if (!aud.includes(this.config.client_id)) {
        throw new Error('Invalid ID token audience');
      }
    }

    this.tokens = tokens;
    this.tokens.expires_at = Date.now() + this.tokens.expires_in * 1000;
    this._saveTokens();
    await this._loadAdministrationAccess(this.tokens.access_token);

    sessionStorage.removeItem(STATE_KEY);
    sessionStorage.removeItem(NONCE_KEY);
    sessionStorage.removeItem(VERIFIER_KEY);

    window.history.replaceState({}, '', '/');
  }

  async _refresh() {
    if (!this.tokens || !this.tokens.refresh_token) return;
    if (this._refreshPromise) {
      return this._refreshPromise;
    }

    const refreshTask = (async () => {
      const previous = { ...this.tokens };
      const response = await fetch(`${this.config.authority}/token`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'refresh_token',
          refresh_token: previous.refresh_token,
          client_id: this.config.client_id,
        }),
      });

      if (!response.ok) {
        this.logout();
        throw new Error('Token refresh failed');
      }

      const refreshed = await response.json();
      const expiresIn = Number(refreshed.expires_in ?? previous.expires_in ?? 900);
      // Merge onto previous tokens so omitted id_token / refresh_token values are preserved.
      this.tokens = {
        ...previous,
        ...refreshed,
        id_token: refreshed.id_token || previous.id_token,
        refresh_token: refreshed.refresh_token || previous.refresh_token,
        expires_in: expiresIn,
        expires_at: Date.now() + expiresIn * 1000,
        administration_access: previous.administration_access === true,
      };
      this._saveTokens();
      await this._loadAdministrationAccess(this.tokens.access_token);
    })();

    this._refreshPromise = refreshTask;
    try {
      await refreshTask;
    } finally {
      if (this._refreshPromise === refreshTask) {
        this._refreshPromise = null;
      }
    }
  }

  async logout() {
    const idTokenHint = this.tokens?.id_token || null;
    const refreshToken = this.tokens?.refresh_token || null;
    this.clearSession();
    if (refreshToken) {
      try {
        await fetch(`${this.config.authority}/revoke`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: new URLSearchParams({
            token: refreshToken,
            token_type_hint: 'refresh_token',
            client_id: this.config.client_id,
          }),
          credentials: 'same-origin',
        });
      } catch {
        // Best-effort revocation before RP-initiated logout redirect
      }
    }
    const params = new URLSearchParams({
      post_logout_redirect_uri: window.location.origin,
    });
    if (idTokenHint) {
      params.set('id_token_hint', idTokenHint);
    }
    window.location.href = `${this.config.authority}/logout?${params.toString()}`;
  }

  _randomString(length) {
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~';
    const randomValues = new Uint8Array(length * 2); // Get extra bytes for rejection sampling
    crypto.getRandomValues(randomValues);
    let result = '';
    let byteIndex = 0;
    const max = 256 - (256 % chars.length);
    while (result.length < length && byteIndex < randomValues.length) {
      const val = randomValues[byteIndex++];
      if (val < max) {
        result += chars[val % chars.length];
      }
    }
    // Fallback: if we somehow didn't get enough chars, fill with simple random
    while (result.length < length) {
      const extra = new Uint8Array(1);
      crypto.getRandomValues(extra);
      result += chars[extra[0] % chars.length];
    }
    return result;
  }

  async _generatePKCE() {
    const verifier = this._randomString(128);
    const encoder = new TextEncoder();
    const data = encoder.encode(verifier);
    const digest = await crypto.subtle.digest('SHA-256', data);
    const challenge = btoa(String.fromCharCode(...new Uint8Array(digest)))
      .replace(/\+/g, '-')
      .replace(/\//g, '_')
      .replace(/=+$/, '');
    return { verifier, challenge };
  }
}

export const authService = new AuthService();
