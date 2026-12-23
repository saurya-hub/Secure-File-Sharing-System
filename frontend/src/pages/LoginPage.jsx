import { useState } from 'react';
import Logo from '../components/Logo';
import PasswordInput from '../components/PasswordInput';
import { IconArrowRight, IconLock, IconShield } from '../components/Icons';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';

export default function LoginPage({ onNavigate, onAuthenticated }) {
  const { login } = useAuth();
  const { notify } = useToast();
  const [identifier, setIdentifier] = useState('');
  const [password, setPassword] = useState('');
  const [fieldErrors, setFieldErrors] = useState({});
  const [serverError, setServerError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const validate = () => {
    const errs = {};
    if (!identifier.trim()) {
      errs.identifier = 'Please enter your email address or username.';
    }
    if (!password) {
      errs.password = 'Please enter your password.';
    }
    setFieldErrors(errs);
    return Object.keys(errs).length === 0;
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setServerError('');
    if (!validate()) return;

    setSubmitting(true);
    try {
      const user = await login(identifier.trim(), password);
      notify({
        title: `Welcome back, ${user.fullName}`,
        message: `Signed in as ${user.role === 'owner' ? 'Owner' : 'Recipient'}.`,
        type: 'success',
      });
      onAuthenticated(user);
    } catch (err) {
      setServerError(err.message);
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
            Protected Vault Access
          </span>
          <h1>Sign in to Your Encrypted Workspace</h1>
          <p>
            Protected with bcrypt password hashing and signed JWT authentication. Owners and
            Recipients are automatically routed to their dedicated role dashboards.
          </p>

          <div className="auth-feature-list">
            <div className="auth-feature-item">
              <div className="auth-feature-icon">
                <IconShield size={18} />
              </div>
              <div>
                <strong>JWT Role-Based Access</strong>
                <span>Strict route protection for Owner &amp; Recipient views</span>
              </div>
            </div>
            <div className="auth-feature-item">
              <div className="auth-feature-icon">
                <IconLock size={18} />
              </div>
              <div>
                <strong>bcrypt Password Security</strong>
                <span>Zero plain-text passwords stored in MongoDB</span>
              </div>
            </div>
          </div>
        </div>

        <div className="auth-brand-footer">
          <button type="button" className="auth-back-link" onClick={() => onNavigate('/')}>
            ← Back to SecureShare Home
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
          <div className="auth-card-header">
            <h2>Login to SecureShare</h2>
            <p>Enter your email or username and password to continue.</p>
          </div>

          <form className="auth-form" onSubmit={handleSubmit} noValidate>
            <div className="form-group">
              <label className="form-label" htmlFor="login-identifier">
                Email or Username
              </label>
              <input
                id="login-identifier"
                name="identifier"
                type="text"
                className={`form-input ${fieldErrors.identifier ? 'input-invalid' : ''}`}
                placeholder="you@company.com or username"
                value={identifier}
                onChange={(e) => {
                  setIdentifier(e.target.value);
                  if (fieldErrors.identifier) setFieldErrors((p) => ({ ...p, identifier: '' }));
                }}
                autoComplete="username"
                required
              />
              {fieldErrors.identifier && <span className="field-error">{fieldErrors.identifier}</span>}
            </div>

            <div className="form-group">
              <div className="label-row">
                <label className="form-label" htmlFor="login-password">
                  Password
                </label>
                <button
                  type="button"
                  className="inline-link-btn"
                  onClick={() => onNavigate('/forgot-password')}
                >
                  Forgot password?
                </button>
              </div>
              <PasswordInput
                id="login-password"
                name="password"
                value={password}
                onChange={(e) => {
                  setPassword(e.target.value);
                  if (fieldErrors.password) setFieldErrors((p) => ({ ...p, password: '' }));
                }}
                placeholder="Enter your password"
                autoComplete="current-password"
                error={fieldErrors.password}
                required
              />
              {fieldErrors.password && <span className="field-error">{fieldErrors.password}</span>}
            </div>

            {serverError && <div className="form-error">{serverError}</div>}

            <button type="submit" className="btn btn-primary btn-lg" disabled={submitting}>
              {submitting ? (
                <>
                  <span className="spinner" aria-hidden="true" />
                  Signing In...
                </>
              ) : (
                <>
                  Login
                  <IconArrowRight size={18} />
                </>
              )}
            </button>
          </form>

          <p className="auth-switch-copy">
            Don&apos;t have an account yet?{' '}
            <button type="button" className="inline-link-btn" onClick={() => onNavigate('/register')}>
              Create an account
            </button>
          </p>
        </div>
      </main>
    </div>
  );
}
