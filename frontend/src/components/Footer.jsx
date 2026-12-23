import Logo from './Logo';
import { IconLock } from './Icons';

export default function Footer({ onOpenAuth }) {
  const year = new Date().getFullYear();

  return (
    <footer className="footer">
      <div className="container">
        <div className="footer-grid">
          <div className="footer-brand">
            <a href="#home" aria-label="SecureShare Home">
              <Logo size={32} />
            </a>
            <p>
              <strong>SecureShare — Secure File Sharing System.</strong> Modern full-stack SaaS
              platform for encrypted file upload, controlled sharing, real-time monitoring, and
              instant access revocation.
            </p>
            <div className="footer-security-pill">
              <IconLock size={14} />
              Protected with AES-256-GCM
            </div>
          </div>

          <div className="footer-col">
            <h4>Navigation</h4>
            <ul>
              <li><a href="#home">Home</a></li>
              <li><a href="#features">Features</a></li>
              <li><a href="#about">About</a></li>
              <li><a href="#contact">Contact</a></li>
            </ul>
          </div>

          <div className="footer-col">
            <h4>Security Features</h4>
            <ul>
              <li><a href="#features">AES-256 File Encryption</a></li>
              <li><a href="#features">Expiring Links</a></li>
              <li><a href="#features">Download Limits</a></li>
              <li><a href="#features">Access Monitoring</a></li>
              <li><a href="#features">Access Revocation</a></li>
            </ul>
          </div>

          <div className="footer-col">
            <h4>Account &amp; API</h4>
            <ul>
              <li>
                <button type="button" className="footer-link-btn" onClick={() => onOpenAuth('login')}>
                  Login
                </button>
              </li>
              <li>
                <button type="button" className="footer-link-btn" onClick={() => onOpenAuth('register')}>
                  Get Started
                </button>
              </li>
              <li><a href="/api/health" target="_blank" rel="noreferrer">API Health Status</a></li>
              <li><a href="#about">Architecture Overview</a></li>
            </ul>
          </div>
        </div>

        <div className="footer-bottom">
          <span>© {year} SecureShare — Secure File Sharing System. All rights reserved.</span>
          <span>React.js • HTML5 • CSS3 • JavaScript • Python REST API</span>
        </div>
      </div>
    </footer>
  );
}
