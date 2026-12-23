/**
 * Client-side password strength evaluator and auth form validators.
 */

export const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
export const USERNAME_REGEX = /^[a-zA-Z0-9_.-]{3,32}$/;

export function evaluatePasswordStrength(password = '') {
  const checks = [
    { key: 'length', label: 'At least 8 characters', passed: password.length >= 8 },
    { key: 'upper', label: 'One uppercase letter (A–Z)', passed: /[A-Z]/.test(password) },
    { key: 'lower', label: 'One lowercase letter (a–z)', passed: /[a-z]/.test(password) },
    { key: 'number', label: 'One number (0–9)', passed: /\d/.test(password) },
    { key: 'special', label: 'One special character (!@#$...)', passed: /[^a-zA-Z0-9]/.test(password) },
  ];

  const passedCount = checks.filter((c) => c.passed).length;

  let score = 0;
  let label = 'Too weak';
  let level = 'weak';

  if (password.length === 0) {
    score = 0;
    label = '';
    level = 'empty';
  } else if (passedCount <= 2) {
    score = 1;
    label = 'Weak';
    level = 'weak';
  } else if (passedCount === 3) {
    score = 2;
    label = 'Fair';
    level = 'fair';
  } else if (passedCount === 4) {
    score = 3;
    label = 'Good';
    level = 'good';
  } else {
    score = 4;
    label = 'Strong';
    level = 'strong';
  }

  return {
    checks,
    passedCount,
    score,
    label,
    level,
    isStrongEnough: passedCount === 5,
  };
}
