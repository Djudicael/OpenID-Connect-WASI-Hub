import { test, expect } from '@playwright/test';
import { login } from './helpers.js';

test('configure mTLS + Token Exchange client and capture documentation screenshots', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 1100 });
  await login(page);

  await page.evaluate(async () => {
    const token = JSON.parse(sessionStorage.getItem('oidc_tokens')).access_token;
    await fetch('/api/realms?limit=1', {
      credentials: 'same-origin',
      headers: { Authorization: `Bearer ${token}` },
    });
  });
  const csrf = (await page.context().cookies()).find(c => c.name === 'oidc_csrf_token')?.value;
  expect(csrf).toBeTruthy();

  const seeded = await page.evaluate(async csrfToken => {
    const token = JSON.parse(sessionStorage.getItem('oidc_tokens')).access_token;
    const call = async (path, options = {}) => {
      const response = await fetch(path, {
        ...options,
        credentials: 'same-origin',
        headers: {
          Authorization: `Bearer ${token}`,
          'Content-Type': 'application/json',
          ...(options.method && options.method !== 'GET' ? { 'X-CSRF-Token': csrfToken } : {}),
        },
      });
      const body = response.status === 204 ? null : await response.json();
      if (!response.ok) throw new Error(`${response.status} ${JSON.stringify(body)}`);
      return body;
    };

    const realm = (await call('/api/realms?limit=1')).items[0];
    let client = (await call(`/api/clients?realm_id=${realm.id}&search=billing-mtls-broker&limit=10`))
      .items.find(c => c.client_id === 'billing-mtls-broker');
    if (!client) {
      client = await call('/api/clients', {
        method: 'POST',
        body: JSON.stringify({
          realm_id: realm.id,
          client_id: 'billing-mtls-broker',
          client_type: 'confidential',
          name: 'Billing mTLS Broker',
          redirect_uris: ['https://billing.example.test/callback'],
          allowed_scopes: ['openid', 'profile', 'email'],
          allowed_grant_types: [
            'client_credentials',
            'urn:ietf:params:oauth:grant-type:token-exchange',
          ],
          pkce_required: true,
          token_endpoint_auth_method: 'tls_client_auth',
          tls_client_auth_san_uri: 'spiffe://example.test/ns/prod/sa/billing-broker',
          tls_client_certificate_bound_access_tokens: true,
        }),
      });
    }
    return { clientId: client.id };
  }, csrf);

  await page.goto(`/clients/${seeded.clientId}`);
  await expect(page.getByText('Mutual-TLS (RFC 8705)')).toBeVisible({ timeout: 10000 });
  await expect(page.locator('.posture-badges')).toContainText('Cert-Bound (x5t#S256)');
  await expect(page.locator('.posture-badges')).toContainText('Token Exchange');
  await expect(page.locator('label.checkbox-row:has-text("Token Exchange (RFC 8693)") input')).toBeChecked();

  if (process.env.UPDATE_DOC_SCREENSHOTS) {
    await page.locator('[data-doc-section="mtls-settings"]').scrollIntoViewIfNeeded();
    await page.screenshot({ path: '../../docs/assets/mtls/client-mtls.png' });
  }

  // Maintenance cleanup flow & screenshot
  await page.goto('/maintenance');
  await expect(page.getByText('Expired State & Token Cleanup')).toBeVisible({ timeout: 10000 });
  await page.getByRole('button', { name: 'Run Cleanup Now' }).click();
  await expect(page.locator('[role="dialog"][aria-label="Run Cleanup"]')).toBeVisible({ timeout: 5000 });
  await page.locator('c-modal[title="Run Cleanup"] c-button:has-text("Confirm")').click();
  await expect(page.getByText('Cleanup Results')).toBeVisible({ timeout: 10000 });
  await expect(page.getByText('MFA ceremonies', { exact: true })).toBeVisible();
  await expect(page.getByText('Social login states', { exact: true })).toBeVisible();

  if (process.env.UPDATE_DOC_SCREENSHOTS) {
    await page.screenshot({ path: '../../docs/assets/operations/maintenance-cleanup.png', fullPage: true });
  }
});
