#!/usr/bin/env node
// Automated Playwright runner for the OpenID Foundation Conformance Suite.
// Executes interactive OIDC Core Basic and FAPI 2.0 plans against the local WASI Hub.

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';

function generatePrivateJwks(kid) {
  const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = privateKey.export({ format: 'jwk' });
  return { keys: [{ ...jwk, kid, use: 'sig', alg: 'PS256' }] };
}

const require = createRequire(import.meta.url);
const { chromium } = require('../../front/admin/node_modules/playwright');

process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';

const OIDF_BASE = process.env.OIDF_BASE || 'https://localhost:8443';
const HUB_ISSUER = process.env.HUB_ISSUER || 'https://auth.localtest.me:8444/realms/master';
const TEST_EMAIL = process.env.OIDF_USER_EMAIL || 'oidf-user@example.com';
const TEST_PASSWORD = process.env.OIDF_USER_PASSWORD || 'OidfTestPass123!';
const CERTS_DIR = path.resolve(path.dirname(new URL(import.meta.url).pathname), '.certs');
const PLAN_FILTER = process.argv[2] || 'all'; // 'basic' | 'fapi2' | 'all'

async function api(method, apiPath, body) {
  const res = await fetch(`${OIDF_BASE}${apiPath}`, {
    method,
    headers: body ? { 'Content-Type': 'application/json' } : {},
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  try {
    return { status: res.status, json: JSON.parse(text) };
  } catch {
    return { status: res.status, text };
  }
}

async function handleBrowserUrl(context, url) {
  const page = await context.newPage();
  try {
    await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 15000 }).catch(() => {});

    for (let step = 0; step < 6; step += 1) {
      const current = page.url();
      if (current.startsWith(OIDF_BASE)) {
        break;
      }

      // Login form on /realms/master/login
      const hasLogin = await page.locator('#loginForm').isVisible({ timeout: 1200 }).catch(() => false);
      if (hasLogin) {
        await page.locator('#email').fill(TEST_EMAIL);
        await page.locator('#password').fill(TEST_PASSWORD);
        await Promise.all([
          page.waitForNavigation({ waitUntil: 'domcontentloaded', timeout: 10000 }).catch(() => {}),
          page.locator('#submitBtn').click(),
        ]);
        await page.waitForTimeout(400);
        continue;
      }

      // Consent page
      const allowBtn = page.locator('button[name="consent_action"][value="allow"]');
      const hasConsent = await allowBtn.isVisible({ timeout: 1200 }).catch(() => false);
      if (hasConsent) {
        await Promise.all([
          page.waitForNavigation({ waitUntil: 'domcontentloaded', timeout: 10000 }).catch(() => {}),
          allowBtn.click(),
        ]);
        await page.waitForTimeout(400);
        continue;
      }

      // Wait briefly in case of JS redirect / form_post auto-submit
      await page.waitForTimeout(500);
      if (page.url() === current) {
        break;
      }
    }
  } finally {
    await page.close();
  }
}

async function runPlan(browser, { name, variant, config }) {
  const qs = new URLSearchParams({ planName: name });
  if (variant) {
    qs.set('variant', JSON.stringify(variant));
  }
  const created = await api('POST', `/api/plan?${qs.toString()}`, config);
  if (created.status >= 300 || !created.json?.id) {
    console.error(`Failed to create plan ${name}:`, created.status, created.json || created.text);
    return { name, modules: [] };
  }

  const planId = created.json.id;
  const modules = created.json.modules || [];
  console.log(`\n=== Running OIDF Plan: ${name} (${modules.length} modules, plan=${planId}) ===`);

  const summary = [];
  for (const mod of modules) {
    const modName = mod.testModule;
    const modVariant = mod.variant ? `&variant=${encodeURIComponent(JSON.stringify(mod.variant))}` : '';
    const started = await api('POST', `/api/runner?test=${encodeURIComponent(modName)}&plan=${encodeURIComponent(planId)}${modVariant}`);
    const testId = started.json?.id;
    if (!testId) {
      console.log(`  [ERROR] ${modName}: failed to start (${JSON.stringify(started.json || started.text)})`);
      summary.push({ modName, result: 'ERROR', failures: ['failed to start'] });
      continue;
    }

    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    const visitedUrls = new Set();
    let finalStatus = 'TIMEOUT';
    let finalResult = 'TIMEOUT';

    try {
      for (let tick = 0; tick < 50; tick += 1) {
        const infoRes = await api('GET', `/api/info/${testId}`);
        const info = infoRes.json || {};
        finalStatus = info.status || '';
        finalResult = info.result || '';

        if (finalStatus === 'FINISHED' || finalStatus === 'INTERRUPTED') {
          break;
        }

        const runnerRes = await api('GET', `/api/runner/${testId}`);
        const browserUrls = runnerRes.json?.browser?.urls || [];
        for (const u of browserUrls) {
          if (!visitedUrls.has(u)) {
            visitedUrls.add(u);
            await handleBrowserUrl(context, u);
          }
        }

        await new Promise((r) => setTimeout(r, 400));
      }
    } finally {
      await context.close();
    }

    const failures = [];
    if (finalResult !== 'PASSED') {
      const logRes = await api('GET', `/api/log/${testId}`);
      for (const entry of logRes.json || []) {
        if (entry.result === 'FAILURE' || entry.result === 'INTERRUPTED' || entry.result === 'WARNING') {
          failures.push(`[${entry.result}] ${entry.src || ''}: ${entry.msg || ''}`);
        }
      }
    }

    const tag = finalResult || finalStatus;
    console.log(`  [${tag}] ${modName}`);
    for (const f of failures.slice(0, 3)) {
      console.log(`      -> ${f}`);
    }
    summary.push({ modName, result: tag, failures });
  }

  const counts = summary.reduce((acc, s) => {
    acc[s.result] = (acc[s.result] || 0) + 1;
    return acc;
  }, {});
  console.log(`=== Summary for ${name}:`, JSON.stringify(counts), '===');
  return { name, modules: summary, counts };
}

async function main() {
  const browser = await chromium.launch({
    headless: true,
    args: ['--host-resolver-rules=MAP *.localtest.me 127.0.0.1'],
  });

  const allowUnexpected = [
    'password_reset_endpoint',
    'email_verification_endpoint',
    'account_recovery_endpoint',
    'token_exchange_endpoint',
    'token_exchange_subject_token_types_supported',
  ];

  const planResults = [];

  try {
    if (PLAN_FILTER === 'all' || PLAN_FILTER === 'basic') {
      planResults.push(await runPlan(browser, {
        name: 'oidcc-basic-certification-test-plan',
        variant: {
          server_metadata: 'discovery',
          client_registration: 'static_client',
        },
        config: {
          alias: 'oidc-hub-basic',
          description: 'Local WASI Hub OIDC Core Basic Certification Plan',
          server: {
            discoveryUrl: `${HUB_ISSUER}/.well-known/openid-configuration`,
            allow_unexpected_metadata_fields: allowUnexpected,
          },
          client: {
            client_id: 'oidf-basic-client-1',
            client_secret: 'OidfBasicSecretOne12345678901234567890!',
            scope: 'openid profile email address phone',
          },
          client2: {
            client_id: 'oidf-basic-client-2',
            client_secret: 'OidfBasicSecretTwo12345678901234567890!',
            scope: 'openid profile email',
          },
        },
      }));
    }

    if (PLAN_FILTER === 'all' || PLAN_FILTER === 'fapi2') {
      const c1Cert = fs.readFileSync(path.join(CERTS_DIR, 'client1.crt'), 'utf8');
      const c1Key = fs.readFileSync(path.join(CERTS_DIR, 'client1.key'), 'utf8');
      const c2Cert = fs.readFileSync(path.join(CERTS_DIR, 'client2.crt'), 'utf8');
      const c2Key = fs.readFileSync(path.join(CERTS_DIR, 'client2.key'), 'utf8');

      planResults.push(await runPlan(browser, {
        name: 'fapi2-security-profile-id2-test-plan',
        variant: {
          client_auth_type: 'mtls',
          sender_constrain: 'mtls',
          authorization_request_type: 'simple',
          openid: 'openid_connect',
          fapi_profile: 'plain_fapi',
        },
        config: {
          alias: 'oidc-hub-fapi2',
          description: 'Local WASI Hub FAPI 2.0 Security Profile Plan (mTLS)',
          server: {
            discoveryUrl: `${HUB_ISSUER}/.well-known/openid-configuration`,
            allow_unexpected_metadata_fields: allowUnexpected,
          },
          client: {
            client_id: 'oidf-fapi2-client-1',
            scope: 'openid profile email',
            jwks: generatePrivateJwks('fapi2-client-1-key'),
          },
          client2: {
            client_id: 'oidf-fapi2-client-2',
            scope: 'openid profile email',
            jwks: generatePrivateJwks('fapi2-client-2-key'),
          },
          mtls: { cert: c1Cert, key: c1Key },
          mtls2: { cert: c2Cert, key: c2Key },
          resource: {
            resourceUrl: `${HUB_ISSUER.replace('https://auth.', 'https://mtls.auth.')}/protocol/openid-connect/userinfo`,
          },
        },
      }));
    }
  } finally {
    await browser.close();
  }

  const failingResults = new Set(['FAILED', 'INTERRUPTED', 'ERROR', 'TIMEOUT', 'UNKNOWN']);
  const totalFailures = planResults.reduce((acc, plan) => {
    const failedModules = (plan.modules || []).filter((m) => failingResults.has(m.result));
    return acc + failedModules.length;
  }, 0);

  if (totalFailures > 0) {
    console.error(`\nConformance run failed: ${totalFailures} module(s) did not pass.`);
    process.exit(1);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
