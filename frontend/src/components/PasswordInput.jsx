import { useState } from 'react';

function IconEyeOff({ size = 18 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M17.94 17.94A10.94 10.94 0 0 1 12 19c-6.2 0-10-7-10-7a19.7 19.7 0 0 1 4.18-5.05" />
      <path d="M9.9 4.24A10.8 10.8 0 0 1 12 4c6.2 0 10 7 10 7a19.8 19.8 0 0 1-2.55 3.63" />
      <path d="M14.12 14.12a3 3 0 0 1-4.24-4.24" />
      <path d="M3 3l18 18" />
    </svg>
  );
}

function IconEyeOpen({ size = 18 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M2 12s3.8-7 10-7 10 7 10 7-3.8 7-10 7-10-7-10-7Z" />
      <circle cx="12" cy="12" r="3" />
    </svg>
  );
}

export default function PasswordInput({
  id,
  name,
  value,
  onChange,
  placeholder,
  autoComplete,
  error,
  required = false,
}) {
  const [visible, setVisible] = useState(false);

  return (
    <div className="password-field-wrap">
      <input
        id={id}
        name={name}
        type={visible ? 'text' : 'password'}
        className={`form-input password-input ${error ? 'input-invalid' : ''}`}
        placeholder={placeholder}
        value={value}
        onChange={onChange}
        autoComplete={autoComplete}
        required={required}
        aria-invalid={Boolean(error)}
      />
      <button
        type="button"
        className="password-toggle-btn"
        onClick={() => setVisible((prev) => !prev)}
        aria-label={visible ? 'Hide password' : 'Show password'}
        title={visible ? 'Hide password' : 'Show password'}
      >
        {visible ? <IconEyeOff /> : <IconEyeOpen />}
      </button>
    </div>
  );
}
