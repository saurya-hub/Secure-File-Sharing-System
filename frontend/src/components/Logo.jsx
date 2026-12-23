export default function Logo({ variant = 'light', size = 34 }) {
  const isDarkText = variant === 'dark';
  return (
    <span className={`brand ${isDarkText ? 'brand-dark' : ''}`}>
      <svg width={size} height={size} viewBox="0 0 40 40" fill="none" aria-hidden="true">
        <defs>
          <linearGradient id={`ss-logo-bg-${variant}`} x1="0" y1="0" x2="40" y2="40" gradientUnits="userSpaceOnUse">
            <stop offset="0" stopColor={isDarkText ? '#0f294a' : '#14b8a6'} stopOpacity={isDarkText ? '1' : '0.25'} />
            <stop offset="1" stopColor={isDarkText ? '#0a192f' : '#0d9488'} stopOpacity={isDarkText ? '1' : '0.12'} />
          </linearGradient>
        </defs>
        <rect
          width="40"
          height="40"
          rx="11"
          fill={`url(#ss-logo-bg-${variant})`}
          stroke="#2dd4bf"
          strokeOpacity={isDarkText ? '0.25' : '0.55'}
          strokeWidth="1.3"
        />
        <path
          d="M20 7.5L31 12V20.2C31 26.7 26.2 32.4 20 34.2C13.8 32.4 9 26.7 9 20.2V12L20 7.5Z"
          fill="#2dd4bf"
          fillOpacity="0.18"
          stroke="#2dd4bf"
          strokeWidth="2"
          strokeLinejoin="round"
        />
        <rect x="16" y="19.2" width="8" height="6.8" rx="1.6" fill="#2dd4bf" />
        <path
          d="M17.6 19.2V17C17.6 15.6 18.7 14.5 20 14.5C21.3 14.5 22.4 15.6 22.4 17V19.2"
          stroke="#2dd4bf"
          strokeWidth="2"
          strokeLinecap="round"
        />
      </svg>
      <span>
        Secure<span className="brand-accent">Share</span>
      </span>
    </span>
  );
}
