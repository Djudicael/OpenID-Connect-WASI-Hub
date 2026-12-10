import { html, render } from 'lit-html';

let sharedSheetPromise = null;
let resolvedSheet = null;
let sheetFailed = false;

function resolveStylesheetHref() {
  if (typeof document === 'undefined') return '/style/bundle.css';
  const headLink = document.querySelector('link[rel="stylesheet"][href*="/style/"]');
  return headLink?.getAttribute('href') || '/style/bundle.css';
}

function canUseAdoptedStyleSheets() {
  return (
    typeof CSSStyleSheet !== 'undefined'
    && typeof CSSStyleSheet.prototype.replace === 'function'
    && typeof ShadowRoot !== 'undefined'
    && 'adoptedStyleSheets' in ShadowRoot.prototype
  );
}

function getSharedStyleSheet() {
  if (resolvedSheet) return Promise.resolve(resolvedSheet);
  if (sheetFailed) return Promise.resolve(null);
  if (!sharedSheetPromise) {
    const href = resolveStylesheetHref();
    sharedSheetPromise = fetch(href, { credentials: 'same-origin' })
      .then((res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return res.text();
      })
      .then(async (cssText) => {
        const sheet = new CSSStyleSheet();
        await sheet.replace(cssText);
        resolvedSheet = sheet;
        return sheet;
      })
      .catch(() => {
        sheetFailed = true;
        return null;
      });
  }
  return sharedSheetPromise;
}

function attachFallbackStylesheetLink(shadowRoot) {
  if (shadowRoot.querySelector('link[data-shared-bundle]')) return;
  const link = document.createElement('link');
  link.rel = 'stylesheet';
  link.href = resolveStylesheetHref();
  link.setAttribute('data-shared-bundle', 'true');
  shadowRoot.prepend(link);
}

export class BaseComponent extends HTMLElement {
  constructor() {
    super();
    this.attachShadow({ mode: 'open' });
    this._attachSharedStyles();
    this._state = {};
    this._abortController = new AbortController();
    this._requestControllers = new Map();
  }

  _attachSharedStyles() {
    if (canUseAdoptedStyleSheets() && !sheetFailed) {
      if (resolvedSheet) {
        this.shadowRoot.adoptedStyleSheets = [resolvedSheet];
        return;
      }
      getSharedStyleSheet().then((sheet) => {
        if (sheet) {
          this.shadowRoot.adoptedStyleSheets = [sheet];
        } else {
          attachFallbackStylesheetLink(this.shadowRoot);
        }
      });
      return;
    }
    attachFallbackStylesheetLink(this.shadowRoot);
  }

  async setState(patch) {
    this._state = { ...this._state, ...patch };
    this._render();
    return this._state;
  }

  get signal() {
    return this._abortController.signal;
  }

  _resetAbort() {
    this._abortController.abort();
    this._abortController = new AbortController();
  }

  /**
   * Abort any previous in-flight request for `key` and return a fresh AbortSignal.
   * All keyed request controllers are also aborted on `disconnectedCallback()`.
   */
  _newRequestSignal(key = 'default') {
    const prev = this._requestControllers.get(key);
    if (prev) prev.abort();
    const next = new AbortController();
    this._requestControllers.set(key, next);
    return next.signal;
  }

  connectedCallback() {
    if (this._abortController.signal.aborted) {
      this._abortController = new AbortController();
    }
    this._render();
  }

  disconnectedCallback() {
    this._abortController.abort();
    for (const controller of this._requestControllers.values()) {
      controller.abort();
    }
    this._requestControllers.clear();
  }

  _render() {
    try {
      render(this.template(), this.shadowRoot);
    } catch (err) {
      console.error(`Component render error in <${this.tagName.toLowerCase()}>:`, err);
      render(
        html`<div class="error-boundary"><details><summary>Component Error</summary><pre>${err.message}\n${err.stack || ''}</pre></details></div>`,
        this.shadowRoot
      );
    }
  }

  template() {
    throw new Error('template() must be implemented');
  }
}
