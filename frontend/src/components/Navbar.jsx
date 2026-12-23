import { useEffect, useState } from 'react';
import Logo from './Logo';
import { IconClose, IconMenu } from './Icons';
import { useAuth } from '../context/AuthContext';

const NAV_ITEMS = [
  { label: 'Home', href: '#home' },
  { label: 'Features', href: '#features' },
  { label: 'About', href: '#about' },
  { label: 'Contact', href: '#contact' },
];

export default function Navbar({ onOpenAuth, onGoDashboard }) {
  const { user } = useAuth();
  const [scrolled, setScrolled] = useState(false);
  const [menuOpen, setMenuOpen] = useState(false);

  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 20);
    onScroll();
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => window.removeEventListener('scroll', onScroll);
  }, []);

  const handleLinkClick = () => setMenuOpen(false);

  return (
    <>
      <header className={`navbar ${scrolled ? 'navbar-scrolled' : ''}`}>
        <div className="navbar-inner">
          <a href="#home" aria-label="SecureShare Home" onClick={handleLinkClick}>
            <Logo />
          </a>

          <nav aria-label="Primary navigation">
            <ul className="nav-links">
              {NAV_ITEMS.map((item) => (
                <li key={item.href}>
                  <a href={item.href} className="nav-link">
                    {item.label}
                  </a>
                </li>
              ))}
            </ul>
          </nav>

          <div className="nav-actions">
            {user ? (
              <button type="button" className="btn btn-primary nav-cta-btn" onClick={onGoDashboard}>
                Open Vault
              </button>
            ) : (
              <>
                <button type="button" className="nav-login-btn" onClick={() => onOpenAuth('login')}>
                  Login
                </button>
                <button
                  type="button"
                  className="btn btn-primary nav-cta-btn"
                  onClick={() => onOpenAuth('register')}
                >
                  Get Started
                </button>
              </>
            )}
          </div>

          <button
            type="button"
            className="nav-toggle"
            aria-label={menuOpen ? 'Close menu' : 'Open menu'}
            aria-expanded={menuOpen}
            onClick={() => setMenuOpen((prev) => !prev)}
          >
            {menuOpen ? <IconClose /> : <IconMenu />}
          </button>
        </div>
      </header>

      {menuOpen && (
        <div className="mobile-menu" role="dialog" aria-label="Mobile navigation">
          {NAV_ITEMS.map((item) => (
            <a key={item.href} href={item.href} className="mobile-link" onClick={handleLinkClick}>
              {item.label}
            </a>
          ))}
          <div className="mobile-actions">
            {user ? (
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => {
                  setMenuOpen(false);
                  onGoDashboard();
                }}
              >
                Open Vault
              </button>
            ) : (
              <>
                <button
                  type="button"
                  className="btn btn-outline-light"
                  onClick={() => {
                    setMenuOpen(false);
                    onOpenAuth('login');
                  }}
                >
                  Login
                </button>
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={() => {
                    setMenuOpen(false);
                    onOpenAuth('register');
                  }}
                >
                  Get Started
                </button>
              </>
            )}
          </div>
        </div>
      )}
    </>
  );
}
