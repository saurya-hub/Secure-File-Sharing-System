import { IconLock, IconShield } from './Icons';

export default function HeroIllustration() {
  return (
    <div className="hero-illustration-wrap" aria-label="Secure file encryption and access control illustration">
      <div className="hero-glow-orb" aria-hidden="true" />

      <div className="hero-chip hero-chip-top float-slow">
        <div className="hero-chip-icon">
          <IconLock size={16} />
        </div>
        <div>
          <strong>AES-256-GCM</strong>
          <span>Zero-knowledge active</span>
        </div>
      </div>

      <svg
        viewBox="0 0 520 430"
        fill="none"
        xmlns="http://www.w3.org/2000/svg"
        className="hero-svg"
        role="img"
        aria-labelledby="ss-hero-illus-title"
      >
        <title id="ss-hero-illus-title">Encrypted vault card with shield and live share controls</title>
        <defs>
          <linearGradient id="panelGrad" x1="30" y1="30" x2="490" y2="390" gradientUnits="userSpaceOnUse">
            <stop offset="0" stopColor="#122b4d" />
            <stop offset="1" stopColor="#08162a" />
          </linearGradient>
          <linearGradient id="shieldGrad" x1="205" y1="88" x2="315" y2="230" gradientUnits="userSpaceOnUse">
            <stop offset="0" stopColor="#5eead4" />
            <stop offset="0.55" stopColor="#14b8a6" />
            <stop offset="1" stopColor="#0f766e" />
          </linearGradient>
          <linearGradient id="barGrad" x1="0" y1="0" x2="1" y2="0">
            <stop offset="0" stopColor="#14b8a6" />
            <stop offset="1" stopColor="#5eead4" />
          </linearGradient>
          <filter id="glow" x="-30%" y="-30%" width="160%" height="160%">
            <feGaussianBlur stdDeviation="14" result="blur" />
            <feMerge>
              <feMergeNode in="blur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
        </defs>

        {/* Orbital Security Rings */}
        <circle cx="260" cy="205" r="185" stroke="#2dd4bf" strokeOpacity="0.12" strokeWidth="1.2" strokeDasharray="6 8" />
        <circle cx="260" cy="205" r="142" stroke="#5eead4" strokeOpacity="0.16" strokeWidth="1" />

        {/* Back Document Card */}
        <g opacity="0.55" transform="rotate(-7 150 220)">
          <rect x="48" y="88" width="190" height="225" rx="18" fill="#0d223f" stroke="#2dd4bf" strokeOpacity="0.22" strokeWidth="1.5" />
          <rect x="74" y="120" width="90" height="10" rx="5" fill="#2dd4bf" fillOpacity="0.45" />
          <rect x="74" y="142" width="136" height="8" rx="4" fill="#9eb4cc" fillOpacity="0.22" />
          <rect x="74" y="160" width="114" height="8" rx="4" fill="#9eb4cc" fillOpacity="0.18" />
          <rect x="74" y="196" width="136" height="46" rx="10" fill="#071528" stroke="#2dd4bf" strokeOpacity="0.2" />
        </g>

        {/* Main Vault Dashboard Window */}
        <rect x="92" y="54" width="356" height="316" rx="22" fill="url(#panelGrad)" stroke="#2dd4bf" strokeOpacity="0.32" strokeWidth="1.6" />

        {/* Window Topbar */}
        <rect x="92" y="54" width="356" height="44" rx="22" fill="#0a1c34" />
        <rect x="92" y="76" width="356" height="22" fill="#0a1c34" />
        <circle cx="118" cy="76" r="5" fill="#ef4444" fillOpacity="0.85" />
        <circle cx="136" cy="76" r="5" fill="#f59e0b" fillOpacity="0.85" />
        <circle cx="154" cy="76" r="5" fill="#2dd4bf" fillOpacity="0.9" />
        <rect x="200" y="69" width="142" height="14" rx="7" fill="#132c4f" />
        <text x="271" y="79" textAnchor="middle" fill="#5eead4" fontSize="9.2" fontFamily="monospace" fontWeight="600">
          vault.secureshare.io
        </text>

        {/* Central Shield Emblem */}
        <g filter="url(#glow)">
          <circle cx="270" cy="176" r="64" fill="#14b8a6" fillOpacity="0.14" />
        </g>
        <path
          d="M270 118L318 138V178C318 209 297 234 270 244C243 234 222 209 222 178V138L270 118Z"
          fill="#07162a"
          stroke="url(#shieldGrad)"
          strokeWidth="3.2"
          strokeLinejoin="round"
        />
        <path
          d="M270 129L308 145V177C308 202 291 223 270 232C249 223 232 202 232 177V145L270 129Z"
          fill="url(#shieldGrad)"
          fillOpacity="0.2"
        />
        {/* Padlock Inside Shield */}
        <rect x="252" y="176" width="36" height="29" rx="7" fill="url(#shieldGrad)" />
        <path
          d="M259 176V166C259 159.9 263.9 155 270 155C276.1 155 281 159.9 281 166V176"
          stroke="#99f6e4"
          strokeWidth="4.2"
          strokeLinecap="round"
        />
        <circle cx="270" cy="189" r="3.4" fill="#06101f" />
        <rect x="268.5" y="191" width="3" height="6" rx="1.5" fill="#06101f" />

        {/* Status Pill */}
        <rect x="195" y="254" width="150" height="24" rx="12" fill="#0f3c42" stroke="#2dd4bf" strokeOpacity="0.45" />
        <circle cx="212" cy="266" r="4" fill="#2dd4bf" />
        <text x="276" y="269.5" textAnchor="middle" fill="#ccfbf1" fontSize="10.2" fontFamily="sans-serif" fontWeight="600">
          Encrypted &amp; Protected
        </text>

        {/* File Rows inside Vault Card */}
        <rect x="120" y="294" width="300" height="28" rx="8" fill="#08162a" stroke="#1c3d69" />
        <rect x="132" y="304" width="12" height="8" rx="2" fill="#2dd4bf" />
        <rect x="152" y="305" width="112" height="6" rx="3" fill="#cbd5e1" fillOpacity="0.7" />
        <rect x="330" y="302" width="78" height="12" rx="6" fill="#0d9488" fillOpacity="0.28" />
        <text x="369" y="311" textAnchor="middle" fill="#5eead4" fontSize="7.8" fontFamily="sans-serif" fontWeight="700">
          2 / 5 DL
        </text>

        <rect x="120" y="330" width="300" height="26" rx="8" fill="#08162a" stroke="#1c3d69" />
        <rect x="132" y="339" width="12" height="8" rx="2" fill="#38bdf8" />
        <rect x="152" y="340" width="90" height="6" rx="3" fill="#cbd5e1" fillOpacity="0.55" />
        <rect x="260" y="340" width="104" height="6" rx="3" fill="#132c4f" />
        <rect x="260" y="340" width="72" height="6" rx="3" fill="url(#barGrad)" />
        <text x="392" y="346" textAnchor="middle" fill="#9eb4cc" fontSize="7.6" fontFamily="monospace" fontWeight="600">
          24h
        </text>

        {/* Accent Connection Nodes */}
        <circle cx="88" cy="245" r="5.5" fill="#2dd4bf" />
        <circle cx="448" cy="145" r="4.5" fill="#5eead4" />
        <path d="M88 245L120 245" stroke="#2dd4bf" strokeOpacity="0.5" strokeWidth="1.5" strokeDasharray="3 3" />
      </svg>

      <div className="hero-chip hero-chip-bottom float-alt">
        <div className="hero-chip-icon">
          <IconShield size={16} />
        </div>
        <div>
          <strong>Instant Revocation</strong>
          <span>1-click link kill switch</span>
        </div>
      </div>
    </div>
  );
}
