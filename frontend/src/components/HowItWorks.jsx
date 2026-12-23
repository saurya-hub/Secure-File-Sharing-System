const STEPS = [
  {
    step: '01',
    title: 'Encrypt & Upload',
    description:
      'Drop any document into your vault. Your browser generates a fresh AES-256-GCM key, computes a SHA-256 checksum, and uploads only encrypted ciphertext.',
  },
  {
    step: '02',
    title: 'Configure Access Policies',
    description:
      'Create a share link with an optional passcode, expiration timer, and strict maximum download cap tailored to your recipient.',
  },
  {
    step: '03',
    title: 'Monitor & Revoke Anytime',
    description:
      'Watch real-time access logs for authorized downloads and blocked attempts. Revoke any link instantaneously whenever collaboration ends.',
  },
];

export default function HowItWorks() {
  return (
    <section className="workflow-section" aria-labelledby="workflow-heading">
      <div className="container">
        <div className="section-header">
          <span className="eyebrow">How It Works</span>
          <h2 id="workflow-heading">Three Steps to Complete File Control</h2>
          <p>
            Designed for clarity and speed without compromising on cryptographic rigor or
            administrative visibility.
          </p>
        </div>

        <div className="workflow-grid">
          {STEPS.map((item) => (
            <div key={item.step} className="workflow-card">
              <div className="workflow-step">{item.step}</div>
              <h3>{item.title}</h3>
              <p>{item.description}</p>
            </div>
          ))}
        </div>
      </div>
    </section>
  );
}
