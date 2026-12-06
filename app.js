/* Secure Task Manager: progressive enhancement. Every feature works without this file;
   with it, forms get toasts, dialogs, live hints and in-place updates.
   CSP-safe: no inline handlers, no eval, same-origin requests only. */
(function () {
  'use strict';

  var SVG_NS = 'http://www.w3.org/2000/svg';
  var THEME_KEY = 'stm-theme';
  var PENDING_TOAST_KEY = 'stm-pending-toast';
  var NETWORK_ERROR = 'Network error — couldn\'t reach the server';
  var EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

  function $(selector, root) { return (root || document).querySelector(selector); }
  function $all(selector, root) { return Array.prototype.slice.call((root || document).querySelectorAll(selector)); }
  function byId(id) { return id ? document.getElementById(id) : null; }

  /* ------------------------------------------------------------- 1. theme */
  function currentTheme() {
    var attr = document.documentElement.getAttribute('data-theme');
    if (attr === 'light' || attr === 'dark') { return attr; }
    return window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
  }

  function toggleTheme() {
    var next = currentTheme() === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    try { window.localStorage.setItem(THEME_KEY, next); } catch (e) { /* ignore */ }
  }

  /* -------------------------------------------------------- 2. mobile nav */
  function setNav(open) {
    document.body.classList.toggle('nav-open', open);
    $all('[data-nav-toggle]').forEach(function (button) {
      button.setAttribute('aria-expanded', open ? 'true' : 'false');
      button.setAttribute('aria-label', open ? 'Close menu' : 'Open menu');
    });
  }

  /* ------------------------------------------------------------ 3. toasts */
  var TOAST_ICONS = { success: 'check-circle', error: 'alert', warning: 'alert', info: 'info' };

  function svgIcon(name, className) {
    var svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('class', 'icon' + (className ? ' ' + className : ''));
    svg.setAttribute('aria-hidden', 'true');
    svg.setAttribute('focusable', 'false');
    var use = document.createElementNS(SVG_NS, 'use');
    use.setAttribute('href', '#i-' + name);
    svg.appendChild(use);
    return svg;
  }

  function dismissToast(toast) {
    if (!toast || toast.classList.contains('is-leaving')) { return; }
    toast.classList.add('is-leaving');
    window.setTimeout(function () {
      if (toast.parentNode) { toast.parentNode.removeChild(toast); }
    }, 200);
  }

  function scheduleToast(toast) {
    var kind = toast.getAttribute('data-toast');
    if (kind === 'error') { return; }               // errors stay until dismissed
    window.setTimeout(function () { dismissToast(toast); }, 5000);
  }

  function showToast(options) {
    var container = byId('toasts');
    if (!container) { return null; }
    var kind = TOAST_ICONS[options.kind] ? options.kind : 'info';

    var toast = document.createElement('div');
    toast.className = 'toast toast--' + kind;
    toast.setAttribute('role', kind === 'error' ? 'alert' : 'status');
    toast.setAttribute('data-toast', kind);
    toast.appendChild(svgIcon(options.icon || TOAST_ICONS[kind], 'toast__icon'));

    var message = document.createElement('p');
    message.className = 'toast__msg';
    message.textContent = options.message || '';
    toast.appendChild(message);

    if (typeof options.retry === 'function') {
      var retry = document.createElement('button');
      retry.type = 'button';
      retry.className = 'btn btn--secondary btn--sm toast__retry';
      retry.textContent = 'Retry';
      retry.addEventListener('click', function () {
        if (toast.parentNode) { toast.parentNode.removeChild(toast); }
        options.retry();                            // only ever on an explicit click
      });
      toast.appendChild(retry);
    }

    var close = document.createElement('button');
    close.type = 'button';
    close.className = 'toast__close';
    close.setAttribute('data-toast-close', '');
    close.setAttribute('aria-label', 'Dismiss notification');
    close.appendChild(svgIcon('x'));
    toast.appendChild(close);

    container.appendChild(toast);
    scheduleToast(toast);
    return toast;
  }

  function showPendingToast() {
    var raw = null;
    try {
      raw = window.sessionStorage.getItem(PENDING_TOAST_KEY);
      if (raw) { window.sessionStorage.removeItem(PENDING_TOAST_KEY); }
    } catch (e) { return; }
    if (!raw) { return; }
    try {
      var data = JSON.parse(raw);
      if (data && typeof data.message === 'string') {
        showToast({ message: data.message, kind: data.kind });
      }
    } catch (e) { /* ignore malformed data */ }
  }

  /* -------------------------------------------------- 4. password toggles */
  function togglePassword(button) {
    var input = byId(button.getAttribute('data-toggle-password'));
    if (!input) { return; }
    var show = input.type === 'password';
    input.type = show ? 'text' : 'password';
    button.setAttribute('aria-pressed', show ? 'true' : 'false');
    button.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
    button.classList.toggle('is-visible', show);
  }

  /* ---------------------------------------------------- 5. strength meter */
  function updateStrength(box) {
    var input = byId(box.getAttribute('data-strength-for'));
    if (!input) { return; }
    var value = input.value;
    var rules = $all('li[data-rule-pattern]', box);
    var met = 0;
    rules.forEach(function (item) {
      var ok = false;
      try { ok = value !== '' && new RegExp(item.getAttribute('data-rule-pattern')).test(value); } catch (e) { ok = false; }
      item.classList.toggle('is-met', ok);
      if (ok) { met += 1; }
    });
    var bar = $('progress', box);
    if (bar) {
      bar.value = met;
      bar.setAttribute('data-level', String(met));
    }
    var label = $('[data-strength-label]', box);
    if (label) {
      var text;
      if (value === '') { text = 'Not set'; }
      else if (rules.length && met >= rules.length) { text = 'Strong'; }
      else if (met <= 2) { text = 'Weak'; }
      else { text = 'Almost there'; }
      label.textContent = text;
    }
  }

  /* ---------------------------------------------------------- 6. counters */
  function updateCounter(counter) {
    var input = byId(counter.getAttribute('data-counter-for'));
    if (!input) { return; }
    var max = parseInt(input.getAttribute('maxlength'), 10);
    var length = input.value.length;
    if (max > 0) {
      counter.textContent = length + '/' + max;
      counter.classList.toggle('is-near', length >= max * 0.9);
    } else {
      counter.textContent = String(length);
    }
  }

  /* ----------------------------------------------------- 7. instant hints */
  function errorElementFor(input) {
    return input.id ? $('[data-error-for="' + input.id + '"]') : null;
  }

  function showFieldError(input, message) {
    var box = errorElementFor(input);
    if (!box) { return; }
    var text = $('[data-error-text]', box);
    if (text) { text.textContent = message; }
    box.hidden = false;
    box.setAttribute('data-js-error', '');
    input.setAttribute('aria-invalid', 'true');
    var field = input.closest('.field');
    if (field) { field.classList.add('field--invalid'); }
  }

  function clearFieldError(input, onlyJsErrors) {
    var box = errorElementFor(input);
    if (!box || box.hidden) { return; }
    if (onlyJsErrors && !box.hasAttribute('data-js-error')) { return; }
    box.hidden = true;
    box.removeAttribute('data-js-error');
    var text = $('[data-error-text]', box);
    if (text) { text.textContent = ''; }
    input.removeAttribute('aria-invalid');
    var field = input.closest('.field');
    if (field) { field.classList.remove('field--invalid'); }
  }

  function checkMatches(form) {
    $all('input[data-match]', form).forEach(function (confirmInput) {
      var other = byId(confirmInput.getAttribute('data-match'));
      if (!other) { return; }
      if (confirmInput.value !== '' && confirmInput.value !== other.value) {
        showFieldError(confirmInput, 'The two passwords don\'t match.');
      } else {
        clearFieldError(confirmInput, true);
      }
    });
  }

  /* ----------------------------------------------------------- 8. dialogs */
  var pendingConfirm = null;

  function canUseDialog(dialog) {
    return !!dialog && typeof dialog.showModal === 'function';
  }

  function closeDialog(dialog) {
    if (dialog && dialog.open) { dialog.close(); }
  }

  function openConfirm(form, submitter) {
    var dialog = byId('confirm-dialog');
    if (!canUseDialog(dialog)) { return false; }
    var title = $('[data-confirm-title]', dialog);
    var text = $('[data-confirm-text]', dialog);
    var ok = $('[data-confirm-ok]', dialog);
    if (title) { title.textContent = form.dataset.confirmTitle || 'Are you sure?'; }
    if (text) { text.textContent = form.dataset.confirmText || 'This cannot be undone.'; }
    if (ok) { ok.textContent = form.dataset.confirmAction || 'Confirm'; }
    pendingConfirm = { form: form, submitter: submitter };
    dialog.showModal();
    return true;
  }

  function confirmAccepted() {
    var pending = pendingConfirm;
    pendingConfirm = null;
    closeDialog(byId('confirm-dialog'));
    if (!pending || !document.body.contains(pending.form)) { return; }
    if (pending.form.hasAttribute('data-ajax') && window.fetch) {
      sendAjax(pending.form, pending.submitter);
    } else {
      pending.form.submit();                        // native submit: no second confirmation
    }
  }

  /* -------------------------------------------------------- 9. ajax forms */
  function updateCounts(counts) {
    if (!counts) { return; }
    Object.keys(counts).forEach(function (key) {
      $all('[data-count="' + key + '"]').forEach(function (el) { el.textContent = String(counts[key]); });
    });
  }

  function refreshEmptyState() {
    if ($('[data-task-card]')) { return; }
    $all('[data-empty]').forEach(function (el) { el.hidden = false; });
    $all('[data-has-tasks]').forEach(function (el) { el.hidden = true; });
  }

  function applyResult(form, mode, json) {
    updateCounts(json.counts);

    if (mode === 'nav') {
      try {
        window.sessionStorage.setItem(PENDING_TOAST_KEY, JSON.stringify({ message: json.message, kind: 'success' }));
      } catch (e) { /* the toast is optional */ }
      window.location.assign(json.redirect || window.location.href);
      return;
    }

    if (mode === 'clear') {
      $all('[data-task-card]').forEach(function (card) { card.remove(); });
    } else {
      var card = form.closest('[data-task-card]');
      if (card) {
        if (json.removed) {
          card.remove();
        } else if (json.html) {
          // Server-rendered, auto-escaped markup from the same Jinja partial as the page.
          var template = document.createElement('template');
          template.innerHTML = String(json.html).trim();
          var fresh = template.content.firstElementChild;
          if (fresh) { card.replaceWith(fresh); }
        }
      }
    }
    refreshEmptyState();
    if (json.message) { showToast({ message: json.message, kind: 'success' }); }
  }

  function sendAjax(form, submitter) {
    var mode = form.getAttribute('data-ajax') || 'card';
    var params = new URLSearchParams(new FormData(form));
    if (submitter && submitter.name) { params.append(submitter.name, submitter.value); }
    var body = params.toString();                   // frozen: a retry re-sends the same body + CSRF token
    var action = form.action;

    function setBusy(busy) {
      if (!document.body.contains(form)) { return; }
      $all('button[type="submit"], button:not([type])', form).forEach(function (button) {
        button.disabled = busy;
        button.classList.toggle('is-loading', busy);
      });
      var card = form.closest('[data-task-card]');
      if (card) { card.classList.toggle('is-busy', busy); }
    }

    function networkError() {
      setBusy(false);
      showToast({ message: NETWORK_ERROR, kind: 'error', icon: 'wifi-off', retry: run });
    }

    function run() {
      if (navigator.onLine === false) { networkError(); return; }
      setBusy(true);
      window.fetch(action, {
        method: 'POST',
        credentials: 'same-origin',
        body: body,
        headers: {
          'Accept': 'application/json',
          'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8',
          'X-Requested-With': 'fetch'
        }
      }).then(function (response) {
        if (response.status >= 500) { networkError(); return null; }
        var type = response.headers.get('Content-Type') || '';
        if (type.indexOf('application/json') === -1) {
          if (response.redirected) { window.location.assign(response.url); return null; }
          setBusy(false);
          showToast({ message: 'Something went wrong. Please refresh the page and try again.', kind: 'error' });
          return null;
        }
        return response.json().then(function (json) {
          if (response.status === 401) {            // logged out or session ended
            window.location.assign((json && json.redirect) || '/login');
            return;
          }
          if (!response.ok || !json || !json.ok) {
            setBusy(false);
            showToast({ message: (json && json.message) || 'Something went wrong. Please try again.', kind: 'error' });
            return;
          }
          setBusy(false);
          applyResult(form, mode, json);
        });
      }).catch(function () {
        networkError();                             // offline, DNS, connection reset, bad JSON
      });
    }

    run();
  }

  /* ----------------------------------------------------- 10. error retry */
  function initRetry(link) {
    var remaining = parseInt(link.getAttribute('data-retry-after'), 10);
    var countdown = $('[data-retry-countdown]');
    if (!(remaining > 0)) { return; }

    function render() {
      if (remaining > 0) {
        link.setAttribute('aria-disabled', 'true');
        link.classList.add('is-disabled');
        if (countdown) { countdown.textContent = 'You can try again in ' + remaining + ' s'; }
      } else {
        link.removeAttribute('aria-disabled');
        link.classList.remove('is-disabled');
        if (countdown) { countdown.textContent = 'You can try again now.'; }
      }
    }

    render();
    var timer = window.setInterval(function () {
      remaining -= 1;
      render();
      if (remaining <= 0) { window.clearInterval(timer); }
    }, 1000);
  }

  /* ------------------------------------------------------ event wiring */
  document.addEventListener('click', function (event) {
    var target = event.target;
    if (!(target instanceof Element)) { return; }

    var disabled = target.closest('[aria-disabled="true"]');
    if (disabled) { event.preventDefault(); return; }

    if (target.closest('[data-theme-toggle]')) { toggleTheme(); return; }

    if (target.closest('[data-nav-toggle]')) {
      setNav(!document.body.classList.contains('nav-open'));
      return;
    }
    if (target.closest('[data-nav-close]')) { setNav(false); return; }

    var toastClose = target.closest('[data-toast-close]');
    if (toastClose) { dismissToast(toastClose.closest('[data-toast]')); return; }

    var passwordToggle = target.closest('[data-toggle-password]');
    if (passwordToggle) { togglePassword(passwordToggle); return; }

    if (target.closest('[data-confirm-ok]')) { confirmAccepted(); return; }

    var closer = target.closest('[data-close-dialog]');
    if (closer) { closeDialog(closer.closest('dialog')); return; }

    if (target.tagName === 'DIALOG') {              // click on the backdrop
      closeDialog(target);
      return;
    }

    var logoutLink = target.closest('[data-logout-link]');
    if (logoutLink) {
      var logoutDialog = byId('logout-dialog');
      if (canUseDialog(logoutDialog)) {
        event.preventDefault();
        setNav(false);
        logoutDialog.showModal();
      }
    }
  });

  document.addEventListener('close', function (event) {
    if (event.target && event.target.id === 'confirm-dialog') { pendingConfirm = null; }
  }, true);

  document.addEventListener('keydown', function (event) {
    if (event.key === 'Escape' && document.body.classList.contains('nav-open')) { setNav(false); }
  });

  document.addEventListener('input', function (event) {
    var input = event.target;
    if (!(input instanceof Element) || !input.id) { return; }

    $all('[data-strength-for="' + input.id + '"]').forEach(updateStrength);
    $all('[data-counter-for="' + input.id + '"]').forEach(updateCounter);

    // Editing a field clears its error (server-rendered or not); the server re-validates on submit.
    clearFieldError(input, false);
    var form = input.closest('form[data-validate]');
    if (form) { checkMatches(form); }
  });

  document.addEventListener('focusout', function (event) {
    var input = event.target;
    if (!(input instanceof HTMLInputElement) || input.type !== 'email') { return; }
    if (!input.closest('form[data-validate]')) { return; }
    var value = input.value.trim();
    if (value !== '' && !EMAIL_RE.test(value)) {
      showFieldError(input, 'Enter a valid e-mail address, like name@example.com.');
    } else {
      clearFieldError(input, true);
    }
  });

  document.addEventListener('change', function (event) {
    var select = event.target;
    if (select instanceof HTMLSelectElement && select.hasAttribute('data-autosubmit') && select.form) {
      select.form.submit();
    }
  });

  document.addEventListener('submit', function (event) {
    var form = event.target;
    if (!(form instanceof HTMLFormElement)) { return; }
    var submitter = event.submitter || null;

    if (form.hasAttribute('data-confirm-title') && openConfirm(form, submitter)) {
      event.preventDefault();
      return;
    }
    if (form.hasAttribute('data-ajax') && window.fetch && window.URLSearchParams) {
      event.preventDefault();
      sendAjax(form, submitter);
      return;
    }
    var button = submitter || $('button[type="submit"]', form);
    if (button && (form.method || '').toLowerCase() === 'post') { button.classList.add('is-loading'); }
  });

  window.addEventListener('pageshow', function () {
    $all('.is-loading').forEach(function (el) {
      el.classList.remove('is-loading');
      if (el.disabled) { el.disabled = false; }
    });
  });

  function init() {
    $all('[data-toast]').forEach(scheduleToast);
    showPendingToast();
    $all('[data-strength-for]').forEach(updateStrength);
    $all('[data-counter-for]').forEach(updateCounter);
    $all('a[data-retry]').forEach(initRetry);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
