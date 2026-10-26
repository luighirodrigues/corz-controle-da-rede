(() => {
  let theme = 'light';
  try { const saved = localStorage.getItem('corz-theme'); if (saved === 'dark' || saved === 'light') theme = saved; } catch {}
  document.documentElement.dataset.theme = theme;
})();
