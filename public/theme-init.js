(() => {
  try {
    const saved = localStorage.getItem('brechas-sur-tema');
    if (saved === 'claro' || saved === 'oscuro') {
      document.documentElement.setAttribute('data-tema', saved);
    }
  } catch {}
})();
