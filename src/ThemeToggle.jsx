import { useState } from 'react';
import { Moon, Sun } from 'lucide-react';

export default function ThemeToggle() {
  const [theme, setTheme] = useState(() => document.documentElement.dataset.theme || 'light');
  function toggle() {
    const next = theme === 'dark' ? 'light' : 'dark';
    document.documentElement.dataset.theme = next;
    document.querySelector('meta[name="theme-color"]')?.setAttribute('content', next === 'dark' ? '#171717' : '#fafafa');
    try { localStorage.setItem('corz-theme', next); } catch { /* Theme still works when storage is unavailable. */ }
    setTheme(next);
  }
  const label = theme === 'dark' ? 'Ativar tema claro' : 'Ativar tema escuro';
  return <button className="icon-button theme-toggle" type="button" aria-label={label} title={label} onClick={toggle}>{theme === 'dark' ? <Sun size={18}/> : <Moon size={18}/>}</button>;
}
