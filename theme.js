/* Applies the saved theme before first paint (loaded synchronously in <head>). */
(function () {
  'use strict';
  try {
    var saved = window.localStorage.getItem('stm-theme');
    if (saved === 'light' || saved === 'dark') {
      document.documentElement.setAttribute('data-theme', saved);
    }
  } catch (e) { /* storage unavailable: follow the system preference */ }
})();
