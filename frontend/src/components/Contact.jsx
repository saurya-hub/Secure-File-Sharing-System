import { useState } from 'react';
import { IconArrowRight, IconMail, IconMapPin, IconShield } from './Icons';
import { api } from '../services/api';
import { useToast } from '../context/ToastContext';

export default function Contact({ onGetStarted }) {
  const { notify } = useToast();
  const [form, setForm] = useState({
    name: '',
    email: '',
    subject: 'Security & Architecture Inquiry',
    message: '',
  });
  const [submitting, setSubmitting] = useState(false);
  const [feedback, setFeedback] = useState(null);
  const [error, setError] = useState('');

  const handleChange = (e) => {
    setForm((prev) => ({ ...prev, [e.target.name]: e.target.value }));
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setFeedback(null);
    setSubmitting(true);
    try {
      const res = await api.submitContact(form);
      setFeedback(`${res.message} (Reference: ${res.ticketId})`);
      setForm({
        name: '',
        email: '',
        subject: 'Security & Architecture Inquiry',
        message: '',
      });
      notify({
        title: 'Message sent',
        message: `Ticket ${res.ticketId} received.`,
        type: 'success',
      });
    } catch (err) {
      setError(err.message);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <>
      <section id="contact" className="contact-section">
        <div className="container">
          <div className="section-header">
            <span className="eyebrow">Contact Us</span>
            <h2>Have Questions About SecureShare?</h2>
            <p>
              Reach out for deployment guidance, security assessments, academic demos, or custom
              enterprise file-sharing workflows.
            </p>
          </div>

          <div className="contact-grid">
            <div className="contact-info-card">
              <h3>Talk to Our Security Team</h3>
              <p>
                Every message submitted through this form is persisted directly via the SecureShare
                REST API (<code className="mono">POST /api/contact</code>).
              </p>

              <div className="contact-detail-list">
                <div className="contact-detail">
                  <div className="contact-detail-icon">
                    <IconMail />
                  </div>
                  <div>
                    <strong>Email Support</strong>
                    <span>security@secureshare.io</span>
                  </div>
                </div>
                <div className="contact-detail">
                  <div className="contact-detail-icon">
                    <IconShield />
                  </div>
                  <div>
                    <strong>Vulnerability Disclosure</strong>
                    <span>pgp-key@secureshare.io</span>
                  </div>
                </div>
                <div className="contact-detail">
                  <div className="contact-detail-icon">
                    <IconMapPin />
                  </div>
                  <div>
                    <strong>Availability</strong>
                    <span>Global Cloud • 24/7 Automated Monitoring</span>
                  </div>
                </div>
              </div>
            </div>

            <div className="contact-form-card">
              <form className="contact-form" onSubmit={handleSubmit}>
                <div className="form-row">
                  <div className="form-group">
                    <label className="form-label" htmlFor="contact-name">
                      Full Name
                    </label>
                    <input
                      id="contact-name"
                      name="name"
                      type="text"
                      className="form-input"
                      placeholder="Jordan Taylor"
                      value={form.name}
                      onChange={handleChange}
                      required
                    />
                  </div>
                  <div className="form-group">
                    <label className="form-label" htmlFor="contact-email">
                      Email Address
                    </label>
                    <input
                      id="contact-email"
                      name="email"
                      type="email"
                      className="form-input"
                      placeholder="jordan@company.com"
                      value={form.email}
                      onChange={handleChange}
                      required
                    />
                  </div>
                </div>

                <div className="form-group">
                  <label className="form-label" htmlFor="contact-subject">
                    Topic
                  </label>
                  <select
                    id="contact-subject"
                    name="subject"
                    className="form-select"
                    value={form.subject}
                    onChange={handleChange}
                  >
                    <option>Security &amp; Architecture Inquiry</option>
                    <option>Enterprise Deployment</option>
                    <option>Technical Support</option>
                    <option>Feedback &amp; Feature Request</option>
                  </select>
                </div>

                <div className="form-group">
                  <label className="form-label" htmlFor="contact-message">
                    Message
                  </label>
                  <textarea
                    id="contact-message"
                    name="message"
                    className="form-textarea"
                    placeholder="Tell us how you plan to use SecureShare..."
                    value={form.message}
                    onChange={handleChange}
                    required
                    minLength={10}
                  />
                </div>

                {error && <div className="form-error">{error}</div>}
                {feedback && <div className="form-success">{feedback}</div>}

                <button type="submit" className="btn btn-primary btn-lg" disabled={submitting}>
                  {submitting ? (
                    <>
                      <span className="spinner" aria-hidden="true" />
                      Sending Message...
                    </>
                  ) : (
                    <>
                      Send Secure Message
                      <IconArrowRight size={18} />
                    </>
                  )}
                </button>
              </form>
            </div>
          </div>
        </div>
      </section>

      <section className="cta-banner">
        <div className="container">
          <div className="cta-card">
            <div>
              <h2>Ready to Take Full Control of Your Shared Files?</h2>
              <p>
                Create a free SecureShare account, encrypt your first document with AES-256-GCM,
                and experience expiring links, download limits, and live access auditing.
              </p>
            </div>
            <div className="cta-buttons">
              <button type="button" className="btn btn-primary btn-lg" onClick={onGetStarted}>
                Get Started Free
                <IconArrowRight size={18} />
              </button>
              <a href="#features" className="btn btn-outline-light btn-lg">
                Explore Features
              </a>
            </div>
          </div>
        </div>
      </section>
    </>
  );
}
