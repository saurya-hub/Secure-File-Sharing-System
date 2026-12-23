import { IconKey, IconServer, IconShield } from './Icons';

export default function About() {
  return (
    <section id="about" className="about-section">
      <div className="container about-grid">
        <div className="about-content">
          <span className="eyebrow eyebrow-dark">About SecureShare</span>
          <h2>Privacy Is Built Into Our Full-Stack Architecture</h2>
          <p>
            Traditional cloud storage platforms hold your decryption keys and keep shared links
            alive indefinitely. SecureShare flips that model by combining client-side AES-256-GCM
            cryptography with a hardened REST API enforcing expiration, download quotas, and
            instant revocation.
          </p>

          <div className="about-pillars">
            <div className="about-pillar">
              <div className="about-pillar-icon">
                <IconKey size={18} />
              </div>
              <div>
                <h4>Zero-Knowledge Key Handling</h4>
                <span>
                  Encryption keys stay in your browser vault or URL fragment—never transmitted to
                  the backend API.
                </span>
              </div>
            </div>

            <div className="about-pillar">
              <div className="about-pillar-icon">
                <IconServer size={18} />
              </div>
              <div>
                <h4>Structured Full-Stack Backend</h4>
                <span>
                  Powered by a modular REST API with MongoDB persistence, bcrypt password hashing,
                  isolated blob storage, and signed JWT tokens.
                </span>
              </div>
            </div>

            <div className="about-pillar">
              <div className="about-pillar-icon">
                <IconShield size={18} />
              </div>
              <div>
                <h4>Transparent Security Controls</h4>
                <span>
                  Every download, failure, and revocation event is logged with timestamp and status
                  for instant accountability.
                </span>
              </div>
            </div>
          </div>
        </div>

        <div className="arch-card" aria-label="SecureShare encryption architecture overview">
          <div className="arch-header">
            <h3>Zero-Knowledge Data Flow</h3>
            <span className="badge badge-active">Live Architecture</span>
          </div>

          <div className="arch-flow">
            <div className="arch-node">
              <div>
                <strong>1. React.js Client (Browser)</strong>
                <small>Web Crypto API • AES-256-GCM + SHA-256</small>
              </div>
              <span className="badge badge-info">Encrypts</span>
            </div>

            <div className="arch-arrow">↓ Encrypted Ciphertext + IV Only ↓</div>

            <div className="arch-node">
              <div>
                <strong>2. SecureShare REST API</strong>
                <small>Auth • Policy Checks • Rate &amp; Expiry Engine</small>
              </div>
              <span className="badge badge-active">Verifies</span>
            </div>

            <div className="arch-arrow">↓ UUID Storage &amp; Audit Metadata ↓</div>

            <div className="arch-node">
              <div>
                <strong>3. Encrypted Vault Storage</strong>
                <small>SQLite3 Metadata • Binary Ciphertext Blobs</small>
              </div>
              <span className="badge badge-warning">Zero-Plaintext</span>
            </div>
          </div>

          <div className="arch-metrics">
            <div>
              <strong>256-bit</strong>
              <span>AES-GCM Cipher</span>
            </div>
            <div>
              <strong>bcrypt</strong>
              <span>Password Hashing</span>
            </div>
            <div>
              <strong>50 MB</strong>
              <span>Max File Upload</span>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
