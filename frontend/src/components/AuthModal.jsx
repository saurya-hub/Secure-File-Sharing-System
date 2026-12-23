import { useEffect, useState } from 'react';
import { IconClose, IconLock } from './Icons';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';

export default function AuthModal({ open, initialMode = 'login', onClose, onSuccess }) {
  const { login, register } = useAuth();
  const { notify } = useToast();
  const [mode, setMode] = useState(initialMode);
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    setMode(initialMode);
    setError('');
  }, [initialMode, open]);

  useEffect(() => {
    if (!open) return undefined;
    const onKeyDown = (e) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      const user =
        mode === 'login'
          ? await login(email.trim(), password)
          : await register(fullName.trim(), email.trim(), password);
      notify({
        title: mode === 'login' ? 'Welcome back' : 'Account created',
        message: `Signed in as ${user.fullName}.`,
        type: 'success',
      });
      onSuccess();
    } catch (err) {
      setError(err.message);
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="auth-modal-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="modal-card">
        <div className="modal-header">
          <div>
            <h3 id="auth-modal-title">
              {mode === 'login' ? 'Sign in to SecureShare' : 'Create Your Secure Vault'}
            </h3>
            <p>
              {mode === 'login'
                ? 'Access your encrypted files, share links, and audit logs.'
                : 'Start encrypting and sharing files with complete control.'}
            </p>
          </div>
          <button type="button" className="modal-close" onClick={onClose} aria-label="Close modal">
            <IconClose />
          </button>
        </div>

        <div className="modal-body">
          <div className="auth-tabs" role="tablist">
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'login'}
              className={`auth-tab ${mode === 'login' ? 'active' : ''}`}
              onClick={() => {
                setMode('login');
                setError('');
              }}
            >
              Login
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'register'}
              className={`auth-tab ${mode === 'register' ? 'active' : ''}`}
              onClick={() => {
                setMode('register');
                setError('');
              }}
            >
              Get Started
            </button>
          </div>

          <form onSubmit={handleSubmit} className="contact-form">
            {mode === 'register' && (
              <div className="form-group">
                <label className="form-label" htmlFor="auth-fullname">
                  Full Name
                </label>
                <input
                  id="auth-fullname"
                  type="text"
                  className="form-input"
                  placeholder="Alex Morgan"
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  required
                  minLength={2}
                  autoComplete="name"
                />
              </div>
            )}

            <div className="form-group">
              <label className="form-label" htmlFor="auth-email">
                Work or Personal Email
              </label>
              <input
                id="auth-email"
                type="email"
                className="form-input"
                placeholder="you@example.com"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                required
                autoComplete="email"
              />
            </div>

            <div className="form-group">
              <label className="form-label" htmlFor="auth-password">
                Password
              </label>
              <input
                id="auth-password"
                type="password"
                className="form-input"
                placeholder={mode === 'login' ? 'Enter your password' : 'Minimum 8 characters'}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
                minLength={mode === 'register' ? 8 : 1}
                autoComplete={mode === 'login' ? 'current-password' : 'new-password'}
              />
            </div>

            {error && <div className="form-error">{error}</div>}

            <button type="submit" className="btn btn-primary btn-lg" disabled={submitting}>
              {submitting ? (
                <>
                  <span className="spinner" aria-hidden="true" />
                  {mode === 'login' ? 'Authenticating...' : 'Creating Vault...'}
                </>
              ) : (
                <>
                  <IconLock size={17} />
                  {mode === 'login' ? 'Sign In to Vault' : 'Create Free Account'}
                </>
              )}
            </button>
          </form>

        </div>
      </div>
    </div>
  );
}
