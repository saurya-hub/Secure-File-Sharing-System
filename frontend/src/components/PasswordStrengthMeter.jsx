import { IconCheck } from './Icons';
import { evaluatePasswordStrength } from '../utils/password';

export default function PasswordStrengthMeter({ password }) {
  if (!password) return null;
  const { checks, score, label, level } = evaluatePasswordStrength(password);

  return (
    <div className="strength-box" aria-live="polite">
      <div className="strength-header">
        <span className="strength-title">Password strength</span>
        <span className={`strength-label strength-${level}`}>{label}</span>
      </div>

      <div className="strength-bars" role="meter" aria-valuemin={0} aria-valuemax={4} aria-valuenow={score}>
        {[1, 2, 3, 4].map((idx) => (
          <span
            key={idx}
            className={`strength-segment ${score >= idx ? `filled-${level}` : ''}`}
          />
        ))}
      </div>

      <ul className="strength-checklist">
        {checks.map((item) => (
          <li key={item.key} className={item.passed ? 'passed' : ''}>
            <span className="strength-check-icon" aria-hidden="true">
              {item.passed ? <IconCheck size={12} /> : '•'}
            </span>
            {item.label}
          </li>
        ))}
      </ul>
    </div>
  );
}
