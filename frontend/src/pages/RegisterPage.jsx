import { useState } from 'react';
import Logo from '../components/Logo';
import PasswordInput from '../components/PasswordInput';
import PasswordStrengthMeter from '../components/PasswordStrengthMeter';
import { IconArrowRight, IconDownloadLimit, IconLock, IconShield, IconUpload } from '../components/Icons';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { EMAIL_REGEX, USERNAME_REGEX, evaluatePasswordStrength } from '../utils/password';

export default function RegisterPage({ onNavigate, onAuthenticated }) {
  const { register } = useAuth();
  const { notify } = useToast();

  const [form, setForm] = useState({
    fullName: '',
    username: '',
    email: '',
    password: '',
    confirmPassword: '',
    role: 'owner',
  });
  const [fieldErrors, setFieldErrors] = useState({});
  const [serverError, setServerError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const updateField = (name, value) => {
    setForm((prev) => ({ ...prev, [name]: value }));
    if (fieldErrors[name]) {
      setFieldErrors((prev) => ({ ...prev, [name]: '' }));
    }
  };

  const validate = () => {
    const errs = {};
    if (form.fullName.trim().length < 2) {
      errs.fullName = 'Full name must be at least 2 characters.';
    }
    if (!USERNAME_REGEX.test(form.username.trim())) {
      errs.username = 'Use 3–32 characters (letters, numbers, dots, underscores, or hyphens).';
    }
    if (!EMAIL_REGEX.test(form.email.trim())) {
      errs.email = 'Please enter a valid email address.';
    }
    const strength = evaluatePasswordStrength(form.password);
    if (!strength.isStrongEnough) {
      errs.password = 'Password must meet all 5 security requirements shown below.';
    }
    if (!form.confirmPassword) {
      errs.confirmPassword = 'Please confirm your password.';
    } else if (form.confirmPassword !== form.password) {
      errs.confirmPassword = 'Passwords do not match.';
    }
    if (!['owner', 'recipient'].includes(form.role)) {
      errs.role = 'Please select Owner or Recipient.';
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
      const user = await register({
        fullName: form.fullName.trim(),
        username: form.username.trim().toLowerCase(),
        email: form.email.trim().toLowerCase(),
        password: form.password,
        confirmPassword: form.confirmPassword,
        role: form.role,
      });
      notify({
        title: 'Account created',
        message: `Welcome to SecureShare, ${user.fullName}!`,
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
            Zero-Knowledge Onboarding
          </span>
          <h1>Create Your SecureShare Account</h1>
          <p>
            Choose your account role below. Owners upload, encrypt, and control shared files;
            Recipients receive and securely decrypt files shared with them.
          </p>

          <div className="auth-feature-list">
            <div className="auth-feature-item">
              <div className="auth-feature-icon">
                <IconShield size={18} />
              </div>
              <div>
                <strong>Hashed with bcrypt (12 rounds)</strong>
                <span>Salted one-way hashes stored securely in MongoDB</span>
              </div>
            </div>
            <div className="auth-feature-item">
              <div className="auth-feature-icon">
                <IconLock size={18} />
              </div>
              <div>
                <strong>AES-256-GCM File Vault</strong>
                <span>End-to-end encrypted uploads with expiring links</span>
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

        <div className="auth-card auth-card-wide">
          <div className="auth-card-header">
            <h2>Register Account</h2>
            <p>Fill in your details and choose whether you are an Owner or Recipient.</p>
          </div>

          <form className="auth-form" onSubmit={handleSubmit} noValidate>
            <div className="form-row">
              <div className="form-group">
                <label className="form-label" htmlFor="reg-fullname">
                  Full Name
                </label>
                <input
                  id="reg-fullname"
                  name="fullName"
                  type="text"
                  className={`form-input ${fieldErrors.fullName ? 'input-invalid' : ''}`}
                  placeholder="Alex Morgan"
                  value={form.fullName}
                  onChange={(e) => updateField('fullName', e.target.value)}
                  autoComplete="name"
                  required
                />
                {fieldErrors.fullName && <span className="field-error">{fieldErrors.fullName}</span>}
              </div>

              <div className="form-group">
                <label className="form-label" htmlFor="reg-username">
                  Username
                </label>
                <input
                  id="reg-username"
                  name="username"
                  type="text"
                  className={`form-input ${fieldErrors.username ? 'input-invalid' : ''}`}
                  placeholder="alex.morgan"
                  value={form.username}
                  onChange={(e) => updateField('username', e.target.value)}
                  autoComplete="username"
                  required
                />
                {fieldErrors.username && <span className="field-error">{fieldErrors.username}</span>}
              </div>
            </div>

            <div className="form-group">
              <label className="form-label" htmlFor="reg-email">
                Email Address
              </label>
              <input
                id="reg-email"
                name="email"
                type="email"
                className={`form-input ${fieldErrors.email ? 'input-invalid' : ''}`}
                placeholder="alex@company.com"
                value={form.email}
                onChange={(e) => updateField('email', e.target.value)}
                autoComplete="email"
                required
              />
              {fieldErrors.email && <span className="field-error">{fieldErrors.email}</span>}
            </div>

            <div className="form-group">
              <span className="form-label" id="role-select-label">
                Select User Role
              </span>
              <div className="role-grid" role="radiogroup" aria-labelledby="role-select-label">
                <button
                  type="button"
                  role="radio"
                  aria-checked={form.role === 'owner'}
                  className={`role-card ${form.role === 'owner' ? 'selected' : ''}`}
                  onClick={() => updateField('role', 'owner')}
                >
                  <div className="role-card-icon">
                    <IconUpload size={18} />
                  </div>
                  <div>
                    <strong>Owner</strong>
                    <span>Upload, encrypt, share &amp; revoke files</span>
                  </div>
                </button>

                <button
                  type="button"
                  role="radio"
                  aria-checked={form.role === 'recipient'}
                  className={`role-card ${form.role === 'recipient' ? 'selected' : ''}`}
                  onClick={() => updateField('role', 'recipient')}
                >
                  <div className="role-card-icon">
                    <IconDownloadLimit size={18} />
                  </div>
                  <div>
                    <strong>Recipient</strong>
                    <span>Receive &amp; decrypt shared files securely</span>
                  </div>
                </button>
              </div>
              {fieldErrors.role && <span className="field-error">{fieldErrors.role}</span>}
            </div>

            <div className="form-row">
              <div className="form-group">
                <label className="form-label" htmlFor="reg-password">
                  Password
                </label>
                <PasswordInput
                  id="reg-password"
                  name="password"
                  value={form.password}
                  onChange={(e) => updateField('password', e.target.value)}
                  placeholder="Create strong password"
                  autoComplete="new-password"
                  error={fieldErrors.password}
                  required
                />
                {fieldErrors.password && <span className="field-error">{fieldErrors.password}</span>}
              </div>

              <div className="form-group">
                <label className="form-label" htmlFor="reg-confirm">
                  Confirm Password
                </label>
                <PasswordInput
                  id="reg-confirm"
                  name="confirmPassword"
                  value={form.confirmPassword}
                  onChange={(e) => updateField('confirmPassword', e.target.value)}
                  placeholder="Re-enter password"
                  autoComplete="new-password"
                  error={fieldErrors.confirmPassword}
                  required
                />
                {fieldErrors.confirmPassword && (
                  <span className="field-error">{fieldErrors.confirmPassword}</span>
                )}
              </div>
            </div>

            <PasswordStrengthMeter password={form.password} />

            {serverError && <div className="form-error">{serverError}</div>}

            <button type="submit" className="btn btn-primary btn-lg" disabled={submitting}>
              {submitting ? (
                <>
                  <span className="spinner" aria-hidden="true" />
                  Creating Account...
                </>
              ) : (
                <>
                  Create {form.role === 'owner' ? 'Owner' : 'Recipient'} Account
                  <IconArrowRight size={18} />
                </>
              )}
            </button>
          </form>

          <p className="auth-switch-copy">
            Already have an account?{' '}
            <button type="button" className="inline-link-btn" onClick={() => onNavigate('/login')}>
              Login here
            </button>
          </p>
        </div>
      </main>
    </div>
  );
}
