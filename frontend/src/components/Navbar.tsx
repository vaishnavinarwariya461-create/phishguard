import { LogOut, ShieldCheck, User } from 'lucide-react';
import { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';

export function Navbar() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const [loggingOut, setLoggingOut] = useState(false);

  const handleLogout = async () => {
    setLoggingOut(true);
    try {
      await logout();
      navigate('/login', { replace: true });
    } finally {
      setLoggingOut(false);
    }
  };

  return (
    <header className="navbar">
      <div className="navbar-inner">
        <Link to="/dashboard" className="auth-brand" style={{ marginBottom: 0, textDecoration: 'none' }}>
          <span className="brand-mark">
            <ShieldCheck size={20} />
          </span>
          <span>
            <span className="brand-name">PhishGuard</span>
            <span className="brand-sub">URL Risk Analyzer</span>
          </span>
        </Link>

        {user && (
          <div className="nav-user">
            <div className="user-pill" title={user.email}>
              <User size={14} />
              <strong>{user.name}</strong>
              <span className="user-pill-email">({user.email})</span>
            </div>
            <button
              type="button"
              className="btn btn-secondary"
              style={{ height: 36, padding: '0 12px', fontSize: '0.84rem' }}
              onClick={handleLogout}
              disabled={loggingOut}
            >
              <LogOut size={15} />
              <span>{loggingOut ? 'Signing out...' : 'Sign out'}</span>
            </button>
          </div>
        )}
      </div>
    </header>
  );
}
