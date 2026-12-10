// m16 (2026-12-10 review): blocked storage (privacy modes) throws
// SecurityError HERE — this file runs at parse time, before anything else,
// so an unguarded throw killed the theme boot (and with it the first paint's
// light/dark decision). A blocked store degrades to the dark default.
try { if (localStorage.getItem('pulsemon_theme') === 'light') document.documentElement.classList.add('light'); } catch (_) {}
