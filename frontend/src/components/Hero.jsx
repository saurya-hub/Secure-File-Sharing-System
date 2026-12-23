import HeroIllustration from './HeroIllustration';
import { IconArrowRight, IconClock, IconLock, IconRevoke, IconShield } from './Icons';

export default function Hero({ onGetStarted }) {
  return (
    <section id="home" className="hero">
      <div className="hero-grid-bg" aria-hidden="true" />
      <div className="container hero-inner">
        <div className="hero-content reveal-up">
          <span className="eyebrow eyebrow-dark">
            <span className="eyebrow-dot" aria-hidden="true" />
            End-to-End Encrypted Cloud Sharing
          </span>

          <h1>
            Share Files Securely. <span className="text-teal">Stay in Control.</span>
          </h1>

          <p className="hero-subtitle">
            Upload, encrypt and share your important files with complete access control.
          </p>

          <div className="hero-actions">
            <button type="button" className="btn btn-primary btn-lg" onClick={onGetStarted}>
              Get Started
              <IconArrowRight size={18} />
            </button>
            <a href="#features" className="btn btn-outline-light btn-lg">
              Explore Features
            </a>
          </div>

          <div className="hero-trust-row">
            <div className="hero-stat">
              <strong>AES-256</strong>
              <span>GCM File Encryption</span>
            </div>
            <div className="hero-stat">
              <strong>Zero-Trust</strong>
              <span>Granular Access Controls</span>
            </div>
            <div className="hero-stat">
              <strong>Real-Time</strong>
              <span>Audit &amp; Revocation</span>
            </div>
          </div>
        </div>

        <div className="hero-visual reveal-up reveal-delay-2">
          <HeroIllustration />
        </div>
      </div>
    </section>
  );
}

export function TrustStrip() {
  const items = [
    { icon: IconLock, label: 'Browser-Side AES-256-GCM' },
    { icon: IconClock, label: 'Auto-Expiring Share Links' },
    { icon: IconShield, label: 'SHA-256 Integrity Check' },
    { icon: IconRevoke, label: 'Instant Access Revocation' },
  ];

  return (
    <div className="trust-strip" aria-label="Security standards">
      <div className="container trust-strip-inner">
        <span className="trust-label">Built for Security-First Teams</span>
        <div className="trust-badges">
          {items.map(({ icon: Icon, label }) => (
            <span key={label} className="trust-badge-item">
              <Icon size={18} />
              {label}
            </span>
          ))}
        </div>
      </div>
    </div>
  );
}
