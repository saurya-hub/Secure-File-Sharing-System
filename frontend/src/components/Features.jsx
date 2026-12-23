import {
  IconActivity,
  IconCheck,
  IconDownloadLimit,
  IconClock,
  IconLock,
  IconRevoke,
  IconShare,
} from './Icons';

const FEATURES = [
  {
    icon: IconLock,
    title: 'AES-256 File Encryption',
    description:
      'Every file is encrypted with industry-standard AES-256-GCM inside your browser using the Web Crypto API before it ever reaches the server.',
    highlight: 'Unique 256-bit key & 96-bit IV per file',
  },
  {
    icon: IconShare,
    title: 'Secure File Sharing',
    description:
      'Generate protected, unguessable share links with optional passcode verification so only intended recipients can access your documents.',
    highlight: 'Zero-knowledge fragment key delivery',
  },
  {
    icon: IconClock,
    title: 'Expiring Links',
    description:
      'Set exact time-to-live windows from one hour to one year. Once expired, the backend automatically blocks every further download request.',
    highlight: 'Server-enforced UTC expiration',
  },
  {
    icon: IconDownloadLimit,
    title: 'Download Limits',
    description:
      'Cap how many times a link can be downloaded—ideal for contracts, invoices, credentials, and confidential client deliverables.',
    highlight: 'Atomic download counter enforcement',
  },
  {
    icon: IconActivity,
    title: 'Access Monitoring',
    description:
      'Track every upload, share creation, authorized download, passcode failure, and blocked access attempt inside a structured audit trail.',
    highlight: 'Timestamped IP & status logging',
  },
  {
    icon: IconRevoke,
    title: 'Access Revocation',
    description:
      'Changed your mind after sending a link? Kill any active share link immediately with a single click—no waiting for cache expiration.',
    highlight: 'Instant one-click link invalidation',
  },
];

export default function Features() {
  return (
    <section id="features" className="features-section">
      <div className="container">
        <div className="section-header">
          <span className="eyebrow">Core Capabilities</span>
          <h2>Enterprise-Grade Security, Effortless Sharing</h2>
          <p>
            Every layer of SecureShare is engineered to protect sensitive data across upload,
            encrypted storage, link distribution, and real-time lifecycle control.
          </p>
        </div>

        <div className="features-grid">
          {FEATURES.map(({ icon: Icon, title, description, highlight }) => (
            <article key={title} className="feature-card">
              <div className="feature-icon">
                <Icon size={24} />
              </div>
              <h3>{title}</h3>
              <p>{description}</p>
              <span className="feature-tag">
                <IconCheck size={15} />
                {highlight}
              </span>
            </article>
          ))}
        </div>
      </div>
    </section>
  );
}
