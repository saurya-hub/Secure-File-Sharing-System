import { useState } from 'react';
import Logo from '../components/Logo';
import PasswordInput from '../components/PasswordInput';
import PasswordStrengthMeter from '../components/PasswordStrengthMeter';
import { IconArrowRight, IconCheck, IconKey, IconShield } from '../components/Icons';
import { api } from '../services/api';
import { EMAIL_REGEX, evaluatePasswordStrength } from '../utils/password';

export default function ForgotPasswordPage({ onNavigate }) {
  const [step, setStep] = useState('request'); // 'request' | 'reset' | 'done'
  const [email, setEmail] = useState('');
  const [resetToken, setResetToken] = useState('');
  const [devTokenHint, setDevTokenHint] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [infoMessage, setInfoMessage] = useState('');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const handleRequest = async (e) => {
    e.preventDefault();
    setError('');
    setInfoMessage('');
    if (!EMAIL_REGEX.test(email.trim())) {
      setError('Please enter a valid email address.');
      return;
    }
    setSubmitting(true);
    try {
      const res = await api.forgotPassword(email.trim().toLowerCase());
      setInfoMessage(res.message);
      if (res.resetToken) {
        setDevTokenHint(res.resetToken);
        setResetToken(res.resetToken);
      }
      setStep('reset');
    } catch (err) {
      setError(err.message);
    } finally {
      setSubmitting(false);
    }
  };

  const handleReset = async (e) => {
    e.preventDefault();
    setError('');
    if (!resetToken.trim()) {
      setError('Please enter the reset token.');
      return;
    }
    if (!evaluatePasswordStrength(newPassword).isStrongEnough) {
      setError('New password must meet all 5 security requirements.');
      return;
    }
    if (confirmPassword !== newPassword) {
      setError('New password and confirmation do not match.');
      return;
    }
    setSubmitting(true);
    try {
      const res = await api.resetPassword({
        token: resetToken.trim(),
        newPassword,
        confirmPassword,
      });
      setInfoMessage(res.message);
      setStep('done');
    } catch (err) {
      setError(err.message);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="auth-page">
      <aside className="auth-brand-panel">
        <button type="button" className="auth-logo-btn" onClick={() => onNavigate('/')}>
          <Logo size={36} />
        </button>

        <div className="auth-brand-copy">
          <span className="eyebrow eyebrow-dark">
            <span className="eyebrow-dot" aria-hidden="true" />
            Account Recovery
          </span>
          <h1>Reset Your Password Securely</h1>
          <p>
            Single-use password reset tokens are hashed with SHA-256 and automatically expired in
            MongoDB. Your new password is immediately re-hashed with bcrypt.
          </p>
          <div className="auth-feature-list">
            <div className="auth-feature-item">
              <div className="auth-feature-icon">
                <IconKey size={18} />
              </div>
              <div>
                <strong>Single-Use Reset Tokens</strong>
                <span>Tokens expire automatically and cannot be reused</span>
              </div>
            </div>
            <div className="auth-feature-item">
              <div className="auth-feature-icon">
                <IconShield size={18} />
              </div>
              <div>
                <strong>Instant bcrypt Re-Hashing</strong>
                <span>Old passwords are permanently replaced</span>
              </div>
            </div>
          </div>
        </div>

        <div className="auth-brand-footer">
          <button type="button" className="auth-back-link" onClick={() => onNavigate('/login')}>
            ← Back to Login
          </button>
        </div>
      </aside>

      <main className="auth-form-panel">
        <div className="auth-mobile-header">
          <button type="button" className="auth-logo-btn" onClick={() => onNavigate('/')}>
            <Logo variant="dark" size={32} />
          </button>
        </div>

        <div className="auth-card">
          {step === 'request' && (
            <>
              <div className="auth-card-header">
                <h2>Forgot Password?</h2>
                <p>Enter your account email to generate a secure password reset token.</p>
              </div>
              <form className="auth-form" onSubmit={handleRequest} noValidate>
                <div className="form-group">
                  <label className="form-label" htmlFor="forgot-email">
                    Registered Email Address
                  </label>
                  <input
                    id="forgot-email"
                    type="email"
                    className="form-input"
                    placeholder="you@company.com"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    required
                  />
                </div>
                {error && <div className="form-error">{error}</div>}
                <button type="submit" className="btn btn-primary btn-lg" disabled={submitting}>
                  {submitting ? 'Generating Reset Token...' : 'Request Reset Token'}
                </button>
              </form>
            </>
          )}

          {step === 'reset' && (
            <>
              <div className="auth-card-header">
                <h2>Set a New Password</h2>
                <p>Paste your reset token and choose a strong replacement password.</p>
              </div>
              {infoMessage && <div className="form-success">{infoMessage}</div>}
              {devTokenHint && (
                <div className="demo-box" style={{ marginTop: 0, marginBottom: '16px' }}>
                  <span>
                    <strong>Dev preview token:</strong>{' '}
                    <code className="mono">{devTokenHint}</code>
                  </span>
                </div>
              )}
              <form className="auth-form" onSubmit={handleReset} noValidate>
                <div className="form-group">
                  <label className="form-label" htmlFor="reset-token">
                    Reset Token
                  </label>
                  <input
                    id="reset-token"
                    type="text"
                    className="form-input mono"
                    placeholder="Paste single-use reset token"
                    value={resetToken}
                    onChange={(e) => setResetToken(e.target.value)}
                    required
                  />
                </div>

                <div className="form-group">
                  <label className="form-label" htmlFor="reset-new-pw">
                    New Password
                  </label>
                  <PasswordInput
                    id="reset-new-pw"
                    name="newPassword"
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    placeholder="Create a strong new password"
                    autoComplete="new-password"
                    required
                  />
                </div>

                <PasswordStrengthMeter password={newPassword} />

                <div className="form-group">
                  <label className="form-label" htmlFor="reset-confirm-pw">
                    Confirm New Password
                  </label>
                  <PasswordInput
                    id="reset-confirm-pw"
                    name="confirmPassword"
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    placeholder="Re-enter new password"
                    autoComplete="new-password"
                    required
                  />
                </div>

                {error && <div className="form-error">{error}</div>}

                <button type="submit" className="btn btn-primary btn-lg" disabled={submitting}>
                  {submitting ? 'Updating Password...' : 'Reset Password'}
                </button>
              </form>
            </>
          )}

          {step === 'done' && (
            <div style={{ textAlign: 'center', padding: '12px 0' }}>
              <div className="empty-state-icon" style={{ background: 'var(--success-bg)', color: 'var(--teal-700)' }}>
                <IconCheck size={26} />
              </div>
              <h2 style={{ marginBottom: '10px' }}>Password Updated!</h2>
              <p style={{ color: 'var(--text-muted)', marginBottom: '24px' }}>{infoMessage}</p>
              <button
                type="button"
                className="btn btn-primary btn-lg"
                onClick={() => onNavigate('/login')}
              >
                Continue to Login
                <IconArrowRight size={18} />
              </button>
            </div>
          )}

          <p className="auth-switch-copy">
            Remembered your password?{' '}
            <button type="button" className="inline-link-btn" onClick={() => onNavigate('/login')}>
              Login here
            </button>
          </p>
        </div>
      </main>
    </div>
  );
}
