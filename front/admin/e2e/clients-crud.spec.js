import { test, expect } from '@playwright/test';
import { login } from './helpers.js';

test.describe('Clients CRUD', () => {
  test.beforeEach(async ({ page }) => {
    await login(page);
  });

  test('can navigate to clients page', async ({ page }) => {
    // Click the "Clients" link in the sidebar
    await page.locator('.sidebar-nav').getByRole('link', { name: 'Clients', exact: true }).click();

    // URL should be /clients
    await expect(page).toHaveURL('/clients');

    // Page heading should contain "Clients"
    await expect(page.getByRole('heading', { name: 'Clients' })).toBeVisible();
  });

  test('can list clients with admin-ui', async ({ page }) => {
    await page.goto('/clients');

    // Wait for the table to load
    await expect(page.locator('c-table')).toBeVisible({ timeout: 10000 });

    // Should have at least the admin-ui client
    await expect(page.locator('text=admin-ui')).toBeVisible({ timeout: 5000 });
  });

  test('can create a client', async ({ page }) => {
    await page.goto('/clients');
    await expect(page.locator('c-table')).toBeVisible({ timeout: 10000 });

    // Click the "+ Add Client" button in the page actions slot
    await page.locator('c-button:has-text("Add Client")').first().click();

    // The modal should open — wait for the "Create Client" title
    await expect(page.locator('[role="dialog"][aria-label="Create Client"]')).toBeVisible({ timeout: 5000 });

    // Client ID is required
    const clientIdInput = page.locator('.field-input[placeholder="e.g. my-web-app"]');
    await clientIdInput.fill('e2e-test-client');

    // Name is required
    const nameInput = page.locator('.field-input[placeholder="e.g. My Web App"]');
    await nameInput.fill('E2E Test Client');

    // Redirect URIs (textarea)
    const redirectUrisInput = page.locator('.field-textarea[placeholder="https://example.com/callback"]');
    await redirectUrisInput.fill('http://localhost:3000/callback');

    // Submit the form by clicking the "Create" button in the modal footer
    await page.locator('c-modal[title="Create Client"] c-button:has-text("Create")').click();

    // The modal should close and the new client should appear in the list
    await expect(page.locator('tr:has-text("e2e-test-client")')).toBeVisible({ timeout: 10000 });

    // A success toast should appear
    await expect(page.locator('text=Client created')).toBeVisible({ timeout: 5000 });
  });

  test('can search clients', async ({ page }) => {
    await page.goto('/clients');

    // Wait for the table to load
    await expect(page.locator('c-table')).toBeVisible({ timeout: 10000 });

    // The search input should be visible
    const searchInput = page.locator('.search-input[placeholder="Search clients..."]');
    await expect(searchInput).toBeVisible({ timeout: 5000 });

    // Type a search query
    await searchInput.fill('admin-ui');

    // Wait for the search to debounce and results to filter
    await page.waitForTimeout(500);

    // The admin-ui client should still be visible
    await expect(page.locator('text=admin-ui')).toBeVisible({ timeout: 5000 });
  });

  test('can view client details', async ({ page }) => {
    await page.goto('/clients');

    // Wait for the table to load
    await expect(page.locator('c-table')).toBeVisible({ timeout: 10000 });

    // Click the "Edit" button on the admin-ui row
    await page.locator('c-button:has-text("Edit")').first().click();

    // Should navigate to the client detail page
    await expect(page).toHaveURL(/\/clients\/[0-9a-f-]+/, { timeout: 5000 });
  });

  test('can configure Mutual-TLS (RFC 8705) settings on a client', async ({ page }) => {
    const clientId = `e2e-mtls-${Date.now()}`;
    await page.goto('/clients');
    await expect(page.locator('c-table')).toBeVisible({ timeout: 10000 });

    // Create a dedicated client so parallel browser projects do not collide
    await page.locator('c-button:has-text("Add Client")').first().click();
    await expect(page.locator('[role="dialog"][aria-label="Create Client"]')).toBeVisible({ timeout: 5000 });
    await page.locator('.field-input[placeholder="e.g. my-web-app"]').fill(clientId);
    await page.locator('.field-input[placeholder="e.g. My Web App"]').fill('E2E mTLS Client');
    await page.locator('.field-textarea[placeholder="https://example.com/callback"]').fill('https://mtls.example.com/callback');
    await page.locator('c-modal[title="Create Client"] c-button:has-text("Create")').click();

    const row = page.locator(`tr:has-text("${clientId}")`);
    await expect(row).toBeVisible({ timeout: 10000 });
    await row.locator('c-button:has-text("Edit")').click();
    await expect(page).toHaveURL(/\/clients\/[0-9a-f-]+/, { timeout: 5000 });

    // Verify Mutual-TLS section is rendered
    await expect(page.getByText('Mutual-TLS (RFC 8705)')).toBeVisible({ timeout: 5000 });

    // Select tls_client_auth, set SAN DNS, and enable certificate-bound access tokens
    const authSelect = page.locator('.field:has(.field-label:text("Token Endpoint Auth Method")) select');
    await authSelect.selectOption('tls_client_auth');

    const sanDnsInput = page.locator('.field:has(.field-label:text("TLS Client Auth SAN DNS")) input');
    await sanDnsInput.fill('e2e-client.internal.example.com');

    const boundCheckbox = page.locator('label.checkbox-row:has-text("Certificate-Bound Access Tokens") input[type="checkbox"]');
    await boundCheckbox.check();

    await page.locator('c-button:has-text("Save Changes")').click();
    await expect(page.locator('text=Client updated')).toBeVisible({ timeout: 10000 });

    // Reload and verify persistence
    await page.reload();
    await expect(authSelect).toHaveValue('tls_client_auth', { timeout: 10000 });
    await expect(sanDnsInput).toHaveValue('e2e-client.internal.example.com');
    await expect(boundCheckbox).toBeChecked();

    // Switch to self_signed_tls_client_auth and import a PEM certificate into Inline JWKS
    await authSelect.selectOption('self_signed_tls_client_auth');
    await sanDnsInput.fill('');
    const pemTextarea = page.locator('.field:has(.field-label:has-text("Import PEM Certificate")) textarea');
    await pemTextarea.fill('-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----');
    await page.locator('c-button:has-text("Add Certificate to Inline JWKS")').click();

    const jwksTextarea = page.locator('.field:has(.field-label:text("Inline JWKS (JSON)")) textarea');
    await expect(jwksTextarea).toHaveValue(/"x5c"/, { timeout: 5000 });
    await page.locator('c-button:has-text("Save Changes")').click();
    await expect(page.locator('text=Client updated')).toBeVisible({ timeout: 10000 });

    await page.reload();
    await expect(authSelect).toHaveValue('self_signed_tls_client_auth', { timeout: 10000 });
    await expect(jwksTextarea).toHaveValue(/"x5c"/);

    // Clean up dedicated client
    await page.goto('/clients');
    await expect(page.locator('c-table')).toBeVisible({ timeout: 10000 });
    const cleanupRow = page.locator(`tr:has-text("${clientId}")`);
    await expect(cleanupRow).toBeVisible({ timeout: 5000 });
    await cleanupRow.locator('c-button:has-text("Delete")').click();
    await expect(page.locator('[role="dialog"][aria-label="Delete Client"]')).toBeVisible({ timeout: 5000 });
    await page.locator('c-modal[title="Delete Client"] c-button:has-text("Confirm")').click();
    await expect(page.locator('text=Client deleted')).toBeVisible({ timeout: 10000 });
  });

  test('can delete a client', async ({ page }) => {
    await page.goto('/clients');

    // Wait for the table to load
    await expect(page.locator('c-table')).toBeVisible({ timeout: 10000 });

    // Find the "e2e-test-client" row and click its "Delete" button
    const e2eClientRow = page.locator('tr:has-text("e2e-test-client")');
    if (await e2eClientRow.isVisible({ timeout: 3000 }).catch(() => false)) {
      await e2eClientRow.locator('c-button:has-text("Delete")').click();

      const confirmDialog = page.locator('[role="dialog"][aria-label="Delete Client"]');
      await expect(confirmDialog).toBeVisible({ timeout: 5000 });
      await page.locator('c-modal[title="Delete Client"] c-button:has-text("Confirm")').click();

      // A success toast should appear
      await expect(page.locator('text=Client deleted')).toBeVisible({ timeout: 10000 });
    }
  });
});
