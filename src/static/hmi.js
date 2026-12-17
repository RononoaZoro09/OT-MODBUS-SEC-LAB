(() => {
  'use strict';

  const panel = document.querySelector('[data-telemetry-url]');
  if (!panel) return;

  const readings = panel.querySelectorAll('[data-register]');
  const status = panel.querySelector('[data-telemetry-status]');
  const quality = panel.querySelector('[data-sample-quality]');
  const sampleSlot = panel.querySelector('[data-sample-time]');
  const sampleTime = document.createElement('time');
  const refresh = panel.querySelector('[data-refresh]');
  const signIn = panel.querySelector('[data-sign-in]');
  const labels = {
    connecting: 'Connecting',
    live: 'Connected',
    offline: 'No connection',
    paused: 'Polling paused',
    refreshing: 'Refreshing',
    expired: 'Session expired',
  };

  let timer;
  let inFlight = false;
  let expired = false;
  let hasSample = false;

  function showState(state) {
    panel.dataset.state = state;
    if (status.textContent !== labels[state]) status.textContent = labels[state];

    const stale = hasSample && state !== 'live';
    const note = stale ? 'Stale / last known values' : hasSample ? 'Current sample' : 'No register values';
    quality.dataset.quality = stale ? 'stale' : hasSample ? 'current' : 'empty';
    if (quality.textContent !== note) quality.textContent = note;
  }

  async function poll() {
    if (inFlight || expired || document.hidden) return;
    window.clearTimeout(timer);
    inFlight = true;
    refresh.setAttribute('aria-disabled', 'true');

    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), 4500);
    try {
      const response = await fetch(panel.dataset.telemetryUrl, {
        cache: 'no-store',
        mode: 'same-origin',
        redirect: 'error',
        headers: { Accept: 'application/json' },
        signal: controller.signal,
      });
      if (response.status === 401) {
        expired = true;
        showState('expired');
        signIn.hidden = false;
        return;
      }
      if (response.status !== 200) throw new Error('Telemetry unavailable');

      const { registers, sampled_at: sampledAt } = await response.json();
      // Keep the previous sample intact unless the whole register snapshot is valid.
      if (!Array.isArray(registers) || registers.length !== readings.length ||
          !registers.every(Number.isSafeInteger) || typeof sampledAt !== 'string' ||
          Number.isNaN(Date.parse(sampledAt))) {
        throw new Error('Invalid register sample');
      }

      readings.forEach((reading, index) => { reading.textContent = String(registers[index]); });
      sampleTime.dateTime = sampledAt;
      sampleTime.textContent = sampledAt.replace('T', ' ');
      if (!hasSample) sampleSlot.replaceChildren(sampleTime);
      hasSample = true;
      showState(document.hidden ? 'paused' : 'live');
    } catch {
      showState('offline');
    } finally {
      window.clearTimeout(timeout);
      inFlight = false;
      if (!expired) {
        refresh.removeAttribute('aria-disabled');
        if (!document.hidden) timer = window.setTimeout(poll, 5000);
      }
    }
  }

  function updateVisibility() {
    if (expired) return;
    if (document.hidden) {
      window.clearTimeout(timer);
      showState('paused');
    } else {
      showState(hasSample ? 'refreshing' : 'connecting');
      poll();
    }
  }

  refresh.hidden = false;
  refresh.addEventListener('click', poll);
  document.addEventListener('visibilitychange', updateVisibility);
  window.addEventListener('pageshow', (event) => {
    if (event.persisted) updateVisibility();
  });
  updateVisibility();
})();


(function () {
  const addButton = document.querySelector('[data-add-register]');
  const rows = document.querySelector('[data-register-rows]');
  const template = document.getElementById('register-row-template');
  if (!addButton || !rows || !template) return;
  addButton.addEventListener('click', () => {
    rows.appendChild(template.content.cloneNode(true));
  });
})();

(function () {
  const toggle = document.getElementById('theme-toggle');
  if (!toggle) return;

  const saved = localStorage.getItem('ot-theme');
  if (saved === 'dark') {
    document.documentElement.setAttribute('data-theme', 'dark');
    toggle.setAttribute('aria-pressed', 'true');
    toggle.textContent = '☀️';
  } else {
    toggle.textContent = '🌙';
  }

  toggle.addEventListener('click', function () {
    const isDark = document.documentElement.getAttribute('data-theme') === 'dark';
    if (isDark) {
      document.documentElement.removeAttribute('data-theme');
      toggle.setAttribute('aria-pressed', 'false');
      toggle.textContent = '🌙';
      localStorage.setItem('ot-theme', 'light');
    } else {
      document.documentElement.setAttribute('data-theme', 'dark');
      toggle.setAttribute('aria-pressed', 'true');
      toggle.textContent = '☀️';
      localStorage.setItem('ot-theme', 'dark');
    }
  });
})();
