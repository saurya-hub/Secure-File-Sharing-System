import { useEffect } from 'react';
import { dashboardPathForRole, useAuth } from '../context/AuthContext';

/**
 * Guards dashboard routes against unauthenticated users and mismatched roles.
 */
export default function ProtectedRoute({ allowedRoles, onNavigate, children }) {
  const { user, loading } = useAuth();

  useEffect(() => {
    if (loading) return;
    if (!user) {
      onNavigate('/login', { replace: true });
      return;
    }
    if (allowedRoles && !allowedRoles.includes(user.role)) {
      onNavigate(dashboardPathForRole(user.role), { replace: true });
    }
  }, [user, loading, allowedRoles, onNavigate]);

  if (loading) {
    return (
      <div
        style={{
          minHeight: '100vh',
          display: 'grid',
          placeItems: 'center',
          background: 'var(--navy-950)',
          color: 'var(--teal-300)',
          fontFamily: 'var(--font-display)',
          fontSize: '1rem',
        }}
      >
        Verifying JWT session...
      </div>
    );
  }

  if (!user) return null;
  if (allowedRoles && !allowedRoles.includes(user.role)) return null;

  return children;
}
