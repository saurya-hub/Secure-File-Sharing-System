import { useCallback, useEffect, useState } from 'react';
import Navbar from './components/Navbar';
import Hero, { TrustStrip } from './components/Hero';
import Features from './components/Features';
import HowItWorks from './components/HowItWorks';
import About from './components/About';
import Contact from './components/Contact';
import Footer from './components/Footer';
import Dashboard from './components/Dashboard';
import RecipientDashboard from './components/RecipientDashboard';
import ShareLanding from './components/ShareLanding';
import ProtectedRoute from './components/ProtectedRoute';
import LoginPage from './pages/LoginPage';
import RegisterPage from './pages/RegisterPage';
import ForgotPasswordPage from './pages/ForgotPasswordPage';
import { AuthProvider, dashboardPathForRole, useAuth } from './context/AuthContext';
import { ToastProvider } from './context/ToastContext';

function parseRoute(pathname) {
  const shareMatch = pathname.match(/^\/share\/([^/]+)\/?$/);
  if (shareMatch) {
    return { view: 'share', token: decodeURIComponent(shareMatch[1]) };
  }
  switch (pathname.replace(/\/+$/, '') || '/') {
    case '/login':
      return { view: 'login', token: null };
    case '/register':
      return { view: 'register', token: null };
    case '/forgot-password':
      return { view: 'forgot-password', token: null };
    case '/owner/dashboard':
      return { view: 'owner-dashboard', token: null };
    case '/recipient/dashboard':
      return { view: 'recipient-dashboard', token: null };
    case '/dashboard':
      return { view: 'dashboard-redirect', token: null };
    default:
      return { view: 'landing', token: null };
  }
}

function AppContent() {
  const { user, loading } = useAuth();
  const [route, setRoute] = useState(() => parseRoute(window.location.pathname));

  const navigate = useCallback((path, { replace = false } = {}) => {
    const [pathname] = path.split('#');
    if (replace) {
      window.history.replaceState({}, '', path);
    } else if (window.location.pathname + window.location.hash !== path) {
      window.history.pushState({}, '', path);
    }
    setRoute(parseRoute(pathname));
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }, []);

  useEffect(() => {
    const onPopState = () => setRoute(parseRoute(window.location.pathname));
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  // Auto-redirect generic /dashboard path to the user's role-specific dashboard.
  useEffect(() => {
    if (route.view !== 'dashboard-redirect' || loading) return;
    if (!user) {
      navigate('/login', { replace: true });
    } else {
      navigate(dashboardPathForRole(user.role), { replace: true });
    }
  }, [route.view, user, loading, navigate]);

  // If already logged in and visiting /login or /register, route straight to their dashboard.
  useEffect(() => {
    if (loading || !user) return;
    if (route.view === 'login' || route.view === 'register') {
      navigate(dashboardPathForRole(user.role), { replace: true });
    }
  }, [route.view, user, loading, navigate]);

  const handleOpenAuth = useCallback(
    (mode = 'login') => {
      if (user) {
        navigate(dashboardPathForRole(user.role));
        return;
      }
      navigate(mode === 'register' ? '/register' : '/login');
    },
    [user, navigate]
  );

  const handleAuthenticated = useCallback(
    (authedUser) => {
      navigate(dashboardPathForRole(authedUser.role), { replace: true });
    },
    [navigate]
  );

  if (route.view === 'login') {
    return <LoginPage onNavigate={navigate} onAuthenticated={handleAuthenticated} />;
  }

  if (route.view === 'register') {
    return <RegisterPage onNavigate={navigate} onAuthenticated={handleAuthenticated} />;
  }

  if (route.view === 'forgot-password') {
    return <ForgotPasswordPage onNavigate={navigate} />;
  }

  if (route.view === 'share' && route.token) {
    return (
      <ShareLanding
        token={route.token}
        onGoHome={() => navigate('/')}
        onGoLogin={() => navigate('/login')}
      />
    );
  }

  if (route.view === 'owner-dashboard') {
    return (
      <ProtectedRoute allowedRoles={['owner']} onNavigate={navigate}>
        <Dashboard onGoHome={() => navigate('/')} />
      </ProtectedRoute>
    );
  }

  if (route.view === 'recipient-dashboard') {
    return (
      <ProtectedRoute allowedRoles={['recipient']} onNavigate={navigate}>
        <RecipientDashboard
          onGoHome={() => navigate('/')}
          onOpenShare={(path) => navigate(path)}
        />
      </ProtectedRoute>
    );
  }

  return (
    <>
      <Navbar
        onOpenAuth={handleOpenAuth}
        onGoDashboard={() => navigate(user ? dashboardPathForRole(user.role) : '/login')}
      />
      <main>
        <Hero onGetStarted={() => handleOpenAuth('register')} />
        <TrustStrip />
        <Features />
        <HowItWorks />
        <About />
        <Contact onGetStarted={() => handleOpenAuth('register')} />
      </main>
      <Footer onOpenAuth={handleOpenAuth} />
    </>
  );
}

export default function App() {
  return (
    <ToastProvider>
      <AuthProvider>
        <AppContent />
      </AuthProvider>
    </ToastProvider>
  );
}
