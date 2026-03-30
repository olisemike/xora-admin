/* eslint-disable no-alert */
import React, { useState, useEffect, createContext, useRef, useCallback } from 'react';

// ============================================
// XORA ADMIN DASHBOARD
// A comprehensive admin interface for Xora Social
// ============================================

// API Configuration
// In development, use '/api' proxy for same-origin cookies
// In production, use VITE_API_URL from environment
const API_BASE = import.meta.env.PROD 
  ? (import.meta.env.VITE_API_URL || 'https://xora-workers-api-production.xorasocial.workers.dev')
  : '/api';

// Auth Context
const AuthContext = createContext(null);

// Get CSRF token from localStorage or cookies
const getCsrfToken = () => {
  const stored = localStorage.getItem('xora_csrf_token');
  if (stored) return stored;
  
  // Fallback to cookie
  const cookies = document.cookie.split(';');
  for (const cookie of cookies) {
    const [name, value] = cookie.trim().split('=');
    if (name === 'csrf_token') {
      return decodeURIComponent(value);
    }
  }
  return null;
};


const storeAdminSessionTokens = (data) => {
  const csrfToken = data?.csrfToken || data?.data?.csrfToken;
  const refreshToken = data?.refreshToken || data?.data?.refreshToken || data?.data?.tokens?.refreshToken;

  if (csrfToken) {
    localStorage.setItem('xora_csrf_token', csrfToken);
  }

  // Admin dashboard may run cross-origin in production, so keep a fallback refresh token.
  if (refreshToken) {
    localStorage.setItem('xora_refresh_token_fallback', refreshToken);
    if (import.meta.env.DEV) {
      console.log('[Admin] Stored refresh token in localStorage as fallback');
    }
  }
};

// API Helper
const api = {
  // Token now managed by backend via httpOnly cookies - not stored in state
  onUnauthorized: null, // Will be set to logout handler
  isRefreshing: false,
  refreshPromise: null,
  
  setToken(token) {
    // No-op: tokens are managed by backend via httpOnly cookies
    if (!token) {
      // On logout, nothing to do - httpOnly cookies cleared by backend
      if (import.meta.env.DEV) {
        console.log('[Admin] Token cleared (managed by backend)');
      }
    }
  },
  
  refreshToken() {
    if (this.refreshPromise) {
      return this.refreshPromise;
    }

    const refreshPromise = (async () => {
      if (this.isRefreshing) {
        console.log('[Admin] Refresh already in progress, skipping...');
        return true;
      }

      try {
        this.isRefreshing = true;
        console.log('[Admin] Attempting token refresh...');

        const body = {};
        const fallbackRefreshToken = localStorage.getItem('xora_refresh_token_fallback');
        if (fallbackRefreshToken) {
          body.refreshToken = fallbackRefreshToken;
          console.log('[Admin] Using fallback refresh token from localStorage');
        }

        const response = await fetch(`${API_BASE}/auth/refresh`, {
          method: 'POST',
          credentials: 'include', // Send and receive httpOnly cookies
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body),
        });

        console.log('[Admin] Refresh response status:', response.status);

        if (response.ok) {
          const data = await response.json();
          storeAdminSessionTokens(data);

          if (import.meta.env.DEV && (data?.refreshToken || data?.data?.refreshToken)) {
            console.log('[Admin] Updated fallback refresh token in localStorage');
          }
          
          console.log('[Admin] ✓ Token refreshed successfully - httpOnly cookies updated by browser');
          return true; // Return true - browser handles httpOnly cookies automatically
        }

        if (response.status === 401) {
          const errorData = await response.json().catch(() => ({}));
          console.warn('[Admin] Refresh token expired or invalid:', errorData);
          console.warn('[Admin] Logging out user...');
          if (this.onUnauthorized) this.onUnauthorized();
          return null;
        }

        // 400 with "Refresh token required" means user is not logged in
        if (response.status === 400) {
          const errorData = await response.json().catch(() => ({}));
          const errorMsg = typeof errorData === 'string' ? errorData : errorData?.error?.message || '';
          
          if (errorMsg.includes('Refresh token required') || errorMsg.includes('refresh token')) {
            console.log('[Admin] No valid session - user not logged in');
            if (this.onUnauthorized) this.onUnauthorized();
            return null;
          }
        }

        const errorText = await response.text().catch(() => 'Unknown error');
        console.error('[Admin] Refresh failed with status', response.status, ':', errorText);

        return null;
      } catch (error) {
        console.error('[Admin] Token refresh exception:', error);
        return false;
      } finally {
        this.isRefreshing = false;
        this.refreshPromise = null;
      }
    })();

    this.refreshPromise = refreshPromise;
    return refreshPromise;
  },
  
  async request(endpoint, options = {}) {
    const headers = {
      'Content-Type': 'application/json',
      ...options.headers,
    };

    // Add CSRF token for state-changing requests
    if (['POST', 'PATCH', 'DELETE', 'PUT'].includes(options.method)) {
      const csrfToken = getCsrfToken();
      if (csrfToken) {
        headers['X-CSRF-Token'] = csrfToken;
      }
    }

    const response = await fetch(`${API_BASE}${endpoint}`, {
      ...options,
      headers,
      credentials: 'include', // Backend manages auth via httpOnly cookies
    });
    
    const data = await response.json();
    
    if (!response.ok) {
      const error = new Error(data.error?.message || 'Request failed');
      error.status = response.status;
      
      // Try to refresh token on 401 (expired access token)
      if (response.status === 401 && !options._isRetry) {
        console.log('[Admin] Got 401, attempting token refresh...');
        const refreshed = await this.refreshToken();
        
        if (refreshed) {
          // Retry original request with new cookie
          return this.request(endpoint, { ...options, _isRetry: true });
        }
        // Refresh failed, onUnauthorized already called
      }
      
      throw error;
    }
    
    return data;
  },
  
  get: (endpoint) => api.request(endpoint),
  post: (endpoint, body) => api.request(endpoint, { method: 'POST', body: JSON.stringify(body) }),
  patch: (endpoint, body) => api.request(endpoint, { method: 'PATCH', body: JSON.stringify(body) }),
  delete: (endpoint) => api.request(endpoint, { method: 'DELETE' }),
};

// ============================================
// COMPONENTS
// ============================================

// Login Screen
function LoginScreen({ onLogin }) {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [twoFACode, setTwoFACode] = useState('');
  const [needs2FA, setNeeds2FA] = useState(false);
  const [deviceCode, setDeviceCode] = useState('');
  const [needsDeviceVerification, setNeedsDeviceVerification] = useState(false);
  const [tempToken, setTempToken] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  const handleLogin = async (e) => {
    e.preventDefault();
    setError('');
    setLoading(true);

    try {
      const data = await api.post('/auth/login', { 
        identifier: email, 
        password,
        deviceInfo: { platform: 'web', appPlatform: 'admin' }
      });
      
      if (data.data?.requiresDeviceVerification) {
        setNeedsDeviceVerification(true);
        setTempToken(data.data.tempToken);
      } else if (data.data?.requires2FA) {
        setNeeds2FA(true);
        setTempToken(data.data.tempToken);
      } else {
        storeAdminSessionTokens(data);
        onLogin(data.data.user);
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const handleDeviceVerify = async (e) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    
    try {
      const data = await api.post('/auth/verify-device', { 
        tempToken, 
        verificationCode: deviceCode 
      });
      
      storeAdminSessionTokens(data);
      onLogin(data.data.user);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const handle2FAVerify = async (e) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    
    try {
      const data = await api.post('/auth/verify-2fa-login', { 
        tempToken, 
        code: twoFACode 
      });
      
      storeAdminSessionTokens(data);
      onLogin(data.data.user);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="login-container">
      <div className="login-card">
        <div className="login-header">
          <div className="logo">
            <span className="logo-icon">◈</span>
            <span className="logo-text">XORA</span>
          </div>
          <h1>Admin Portal</h1>
          <p>Sign in to access the dashboard</p>
        </div>
        
        {error && typeof error === 'string' ? <div className="error-message">{error}</div> : null}
        
        {(() => {
          if (!needsDeviceVerification && !needs2FA) {
            return (
              <form onSubmit={handleLogin}>
                <div className="input-group">
                  <label>Email</label>
                  <input
                    type="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                    placeholder="admin@xora.com"
                    required
                  />
                </div>
                <div className="input-group">
                  <label>Password</label>
                  <input
                    type="password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="••••••••"
                    required
                  />
                </div>
                <button type="submit" className="btn-primary" disabled={loading}>
                  {loading ? 'Signing in...' : 'Sign In'}
                </button>
              </form>
            );
          } if (needsDeviceVerification) {
            return (
              <form onSubmit={handleDeviceVerify}>
                <div className="verification-notice">
                  <p>🔐 Device verification required</p>
                  <p>A verification code has been sent to your email.</p>
                </div>
                <div className="input-group">
                  <label>Verification Code</label>
                  <input
                    type="text"
                    value={deviceCode}
                    onChange={(e) => setDeviceCode(e.target.value)}
                    placeholder="Enter 6-digit code"
                    maxLength={6}
                    required
                  />
                </div>
                <button type="submit" className="btn-primary" disabled={loading}>
                  {loading ? 'Verifying...' : 'Verify Device'}
                </button>
              </form>
            );
          } 
            return (
              <form onSubmit={handle2FAVerify}>
                <div className="input-group">
                  <label>2FA Code</label>
                  <input
                    type="text"
                    value={twoFACode}
                    onChange={(e) => setTwoFACode(e.target.value)}
                    placeholder="Enter 6-digit code"
                    maxLength={6}
                    required
                  />
                </div>
                <button type="submit" className="btn-primary" disabled={loading}>
                  {loading ? 'Verifying...' : 'Verify'}
                </button>
              </form>
            );
          
        })()}
      </div>
    </div>
  );
}

// Sidebar Navigation
function Sidebar({ currentPage, setCurrentPage, user, onLogout }) {
  const navItems = [
    { id: 'dashboard', icon: '◉', label: 'Dashboard' },
    { id: 'reports', icon: '⚑', label: 'Reports' },
    { id: 'users', icon: '◎', label: 'Users' },
    { id: 'ads', icon: '◧', label: 'Advertisements' },
    { id: 'posts', icon: '📄', label: 'Posts' },
    { id: 'curator', icon: '✦', label: 'Social Curator' },
    { id: 'analytics', icon: '◫', label: 'Analytics' },
    { id: 'admins', icon: '◆', label: 'Admin Users' },
    { id: 'audit', icon: '◈', label: 'Audit Logs' },
    { id: 'cache', icon: '💾', label: 'Cache Management' },
    { id: 'settings', icon: '⚙', label: 'Settings' },
  ];

  return (
    <aside className="sidebar">
      <div className="sidebar-header">
        <div className="logo">
          <span className="logo-icon">◈</span>
          <span className="logo-text">XORA</span>
        </div>
        <span className="badge">ADMIN</span>
      </div>
      
      <nav className="sidebar-nav">
        {navItems.map(item => (
          <button
            key={item.id}
            className={`nav-item ${currentPage === item.id ? 'active' : ''}`}
            onClick={() => setCurrentPage(item.id)}
          >
            <span className="nav-icon">{item.icon}</span>
            <span className="nav-label">{item.label}</span>
          </button>
        ))}
      </nav>
      
      <div className="sidebar-footer">
        <div className="user-info">
          <div className="user-avatar">
            {user?.avatar_url ? (
              <img src={user.avatar_url} alt={user.name} />
            ) : (
              <span>{user?.name?.[0] || 'A'}</span>
            )}
          </div>
          <div className="user-details">
            <span className="user-name">{user?.name || 'Admin'}</span>
            <span className="user-role">Super Admin</span>
          </div>
        </div>
        <button className="btn-logout" onClick={onLogout}>
          Logout
        </button>
      </div>
    </aside>
  );
}

// Dashboard Page
function DashboardPage({ setCurrentPage }) {
  const [stats, setStats] = useState(null);
  const [loading, setLoading] = useState(true);

  const loadStats = async () => {
    try {
      const data = await api.get('/admin/analytics');
      setStats(data.data);
    } catch (err) {
      if (import.meta.env.DEV) console.error('[Admin] Failed to load stats:', err);
      // Set empty stats on error to prevent crashes
      setStats({});
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadStats();
  }, []);

  const handleUsersClick = () => {
    console.log('Navigating to users page');
    setCurrentPage('users');
  };

  const handlePostsClick = () => {
    console.log('Navigating to posts page');
    setCurrentPage('posts');
  };

  if (loading) {return <LoadingSpinner />;}

  return (
    <div className="page dashboard-page">
      <header className="page-header">
        <h1>Dashboard</h1>
        <p>Welcome back! Here's what's happening on Xora.</p>
      </header>
      
      <div className="stats-grid">
        <StatCard 
          icon="◎" 
          label="Total Users" 
          value={stats?.totalUsers || 0} 
          change="+12%" 
          positive 
          onClick={handleUsersClick}
        />
        <StatCard 
          icon="◧" 
          label="Total Posts" 
          value={stats?.totalPosts || 0} 
          change="+8%" 
          positive 
          onClick={handlePostsClick}
        />
        <StatCard 
          icon="◉" 
          label="Active Today" 
          value={stats?.activeUsers24h || 0} 
          change="+5%" 
          positive 
        />
        <StatCard 
          icon="⚑" 
          label="Pending Reports" 
          value={stats?.pendingReports || 0} 
          change="-3%" 
          positive 
        />
      </div>
      
      <div className="dashboard-grid">
        <div className="card recent-activity">
          <h3>Recent Activity</h3>
          <ActivityFeed />
        </div>
        <div className="card quick-actions">
          <h3>Quick Actions</h3>
          <div className="actions-list">
            <button className="action-btn">
              <span className="action-icon">⚑</span>
              Review Reports
            </button>
            <button className="action-btn">
              <span className="action-icon">◧</span>
              Create Ad
            </button>
            <button className="action-btn">
              <span className="action-icon">◎</span>
              Verify User
            </button>
            <button className="action-btn">
              <span className="action-icon">◫</span>
              Export Analytics
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}

function StatCard({ icon, label, value, change, positive, onClick }) {
  return (
    <div className={`stat-card ${onClick ? 'clickable' : ''}`}>
      {typeof onClick === 'function' && (
        <button 
          className="stat-card-button" 
          onClick={onClick}
          aria-label={`Go to ${label || ''} page`}
        />
      )}
      <div className="stat-icon">{icon}</div>
      <div className="stat-content">
        <span className="stat-value">{typeof value === 'number' ? value.toLocaleString() : value}</span>
        <span className="stat-label">{label}</span>
      </div>
      <span className={`stat-change ${positive ? 'positive' : 'negative'}`}>
        {change}
      </span>
    </div>
  );
}

function ActivityFeed() {
  return (
    <div className="activity-feed">
      <div className="activity-item">
        <span className="activity-icon">◎</span>
        <div className="activity-content">
          <span>New user registered: <strong>@johndoe</strong></span>
          <span className="activity-time">2 minutes ago</span>
        </div>
      </div>
      <div className="activity-item">
        <span className="activity-icon warning">⚑</span>
        <div className="activity-content">
          <span>New report submitted for post #12345</span>
          <span className="activity-time">5 minutes ago</span>
        </div>
      </div>
      <div className="activity-item">
        <span className="activity-icon success">✓</span>
        <div className="activity-content">
          <span>Ad campaign &quot;Summer Sale&quot; approved</span>
          <span className="activity-time">15 minutes ago</span>
        </div>
      </div>
    </div>
  );
}

// Reports Page
function ReportsPage() {
  const [reports, setReports] = useState([]);
  const [status, setStatus] = useState('pending');
  const [loading, setLoading] = useState(true);
  const [selectedReport, setSelectedReport] = useState(null);
  const [error, setError] = useState(null);
  const [resolving, setResolving] = useState(false);

  const loadReports = async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await api.get(`/admin/reports?status=${status}`);
      setReports(data.data?.reports || []);
    } catch (err) {
      if (import.meta.env.DEV) console.error('[Admin] Failed to load reports:', err);
      setError(`Failed to load reports: ${  err.message}`);
      setReports([]);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadReports();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [status]);

  const resolveReport = async (reportId, resolution) => {
    setResolving(true);
    try {
      await api.post(`/admin/reports/${reportId}/resolve`, { resolution });
      loadReports();
      setSelectedReport(null);
    } catch (err) {
      if (import.meta.env.DEV) console.error('[Admin] Failed to resolve report:', err);
      alert(`Failed to resolve report: ${  err.message}`);
    } finally {
      setResolving(false);
    }
  };

  return (
    <div className="page reports-page">
      <header className="page-header">
        <h1>Reports & Moderation</h1>
        <div className="header-actions">
          <select value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="pending">Pending</option>
            <option value="under_review">Under Review</option>
            <option value="resolved">Resolved</option>
            <option value="dismissed">Dismissed</option>
          </select>
        </div>
      </header>

      {error ? <div className="error-banner">
          <span>{error}</span>
          <button onClick={() => setError(null)}>×</button>
        </div> : null}

      {loading ? (
        <LoadingSpinner />
      ) : (
        <div className="reports-list">
          {reports.length === 0 ? (
            <div className="empty-state">
              <span className="empty-icon">✓</span>
              <h3>No {status} reports</h3>
              <p>All caught up! No reports to review.</p>
            </div>
          ) : (
            reports.map(report => (
              <div key={report.id} className="report-card">
                <div className="report-header">
                  <span className={`report-category ${report.category}`}>
                    {report.category}
                  </span>
                  <span className="report-time">
                    {new Date(report.created_at * 1000).toLocaleDateString()}
                  </span>
                </div>
                <div className="report-content">
                  {/* Show reporter info if available */}
                  {report.reporter ? <p><strong>Reporter:</strong> @{report.reporter.username || 'unknown'} ({report.reporter.type})</p> : null}
                  <p><strong>Target:</strong> {report.target_type} #{report.target_id}</p>
                  {/* Show target author if available */}
                  {report.target_author ? <p><strong>Target Author:</strong> @{report.target_author.username || 'unknown'}</p> : null}
                  {/* Show target content preview if available */}
                  {report.target?.content ? <p className="content-preview"><strong>Content:</strong> {report.target.content.substring(0, 200)}{report.target.content.length > 200 ? '...' : ''}</p> : null}
                  <p><strong>Description:</strong> {report.description || 'No description provided'}</p>
                </div>
                <div className="report-actions">
                  <button
                    className="btn-secondary"
                    onClick={() => setSelectedReport(report)}
                  >
                    Review
                  </button>
                </div>
              </div>
            ))
          )}
        </div>
      )}

      {selectedReport && typeof selectedReport === 'object' ? <Modal onClose={() => setSelectedReport(null)}>
          <h2>Review Report</h2>
          <div className="report-detail">
            <p><strong>Category:</strong> {selectedReport.category || 'N/A'}</p>
            {selectedReport.reporter ? <p><strong>Reported by:</strong> @{selectedReport.reporter.username} ({selectedReport.reporter.type})</p> : null}
            <p><strong>Target:</strong> {selectedReport.target_type || 'N/A'} #{selectedReport.target_id || ''}</p>
            {selectedReport.target_author ? <p><strong>Content Author:</strong> @{selectedReport.target_author.username}</p> : null}
            {selectedReport.target?.content ? <div className="target-content-box">
                <strong>Content:</strong>
                <p>{selectedReport.target.content}</p>
              </div> : null}
            <p><strong>Description:</strong> {selectedReport.description || 'N/A'}</p>
          </div>
          <div className="modal-actions">
            <button
              className="btn-danger"
              onClick={() => resolveReport(selectedReport.id, 'Content removed - violated guidelines')}
              disabled={resolving}
            >
              {resolving ? 'Processing...' : 'Remove Content'}
            </button>
            <button
              className="btn-secondary"
              onClick={() => resolveReport(selectedReport.id, 'Dismissed - no violation found')}
              disabled={resolving}
            >
              {resolving ? 'Processing...' : 'Dismiss'}
            </button>
          </div>
        </Modal> : null}
    </div>
  );
}

// Users Page
function UsersPage() {
  const [searchQuery, setSearchQuery] = useState('');
  const [users, setUsers] = useState([]);
  const [loading, setLoading] = useState(true);
  const [_selectedUser, _setSelectedUser] = useState(null);
  const [actionModal, setActionModal] = useState(null);

  const loadAllUsers = async () => {
    setLoading(true);
    try {
      const data = await api.get('/admin/users');
      setUsers(data.data?.users || []);
    } catch (err) {
      console.error('Failed to load users:', err);
      // Fallback to search if /admin/users doesn't exist
      setUsers([]);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAllUsers();
  }, []);

  const searchUsers = async () => {
    if (!searchQuery.trim()) {
      loadAllUsers();
      return;
    }
    setLoading(true);
    try {
      const data = await api.get(`/search?q=${encodeURIComponent(searchQuery)}&type=users`);
      setUsers(data.data?.users || []);
    } catch (err) {
      console.error('Search failed:', err);
    } finally {
      setLoading(false);
    }
  };

  const banUser = async (userId, reason, duration, permanent) => {
    try {
      await api.post(`/admin/users/${userId}/ban`, { reason, duration, permanent });
      setActionModal(null);
      searchUsers();
    } catch (err) {
      console.error('Ban failed:', err);
    }
  };

  const verifyUser = async (userId) => {
    try {
      await api.post(`/admin/users/${userId}/verify`);
      searchUsers();
    } catch (err) {
      console.error('Verify failed:', err);
    }
  };

  return (
    <div className="page users-page">
      <header className="page-header">
        <h1>User Management</h1>
      </header>
      
      <div className="search-bar">
        <input
          type="text"
          placeholder="Search users by username or name..."
          value={searchQuery}
          onChange={(e) => setSearchQuery(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && searchUsers()}
        />
        <button onClick={searchUsers} disabled={loading}>
          {loading ? 'Searching...' : 'Search'}
        </button>
        <button onClick={loadAllUsers} disabled={loading} className="btn-secondary">
          {loading ? 'Loading...' : 'Refresh'}
        </button>
      </div>
      
      <div className="users-grid">
        {users.map(user => (
          <div key={user.id} className="user-card">
            <div className="user-avatar">
              {user.avatar_url ? (
                <img src={user.avatar_url} alt={user.name} />
              ) : (
                <span>{user.name?.[0] || '?'}</span>
              )}
              {user.verified === true && <span className="verified-badge">✓</span>}
            </div>
            <div className="user-info">
              <h4>{user.name}</h4>
              <span className="username">@{user.username}</span>
            </div>
            <div className="user-actions">
              <button 
                className="btn-small"
                onClick={() => verifyUser(user.id)}
                disabled={user.verified}
              >
                {user.verified ? 'Verified' : 'Verify'}
              </button>
              <button 
                className="btn-small btn-danger"
                onClick={() => setActionModal({ type: 'ban', user })}
              >
                Ban
              </button>
            </div>
          </div>
        ))}
      </div>
      
      {actionModal?.type === 'ban' && (
        <BanUserModal 
          user={actionModal.user}
          onBan={banUser}
          onClose={() => setActionModal(null)}
        />
      )}
    </div>
  );
}

function BanUserModal({ user, onBan, onClose }) {
  const [reason, setReason] = useState('');
  const [duration, setDuration] = useState(24);
  const [permanent, setPermanent] = useState(false);

  return (
    <Modal onClose={onClose}>
      <h2>Ban User</h2>
      <p>Banning @{user.username}</p>
      
      <div className="input-group">
        <label>Reason</label>
        <textarea
          value={reason}
          onChange={(e) => setReason(e.target.value)}
          placeholder="Enter reason for ban..."
          rows={3}
        />
      </div>
      
      <div className="input-group">
        <label className="checkbox-label">
          <input
            type="checkbox"
            checked={permanent}
            onChange={(e) => setPermanent(e.target.checked)}
          />
          Permanent Ban
        </label>
      </div>
      
      {!permanent && (
        <div className="input-group">
          <label>Duration (hours)</label>
          <input
            type="number"
            value={duration}
            onChange={(e) => setDuration(parseInt(e.target.value, 10) || 1)}
            min={1}
          />
        </div>
      )}
      
      <div className="modal-actions">
        <button className="btn-secondary" onClick={onClose}>Cancel</button>
        <button 
          className="btn-danger"
          onClick={() => onBan(user.id, reason, duration, permanent)}
        >
          Ban User
        </button>
      </div>
    </Modal>
  );
}

// Advertisements Page
function AdsPage() {
  const [ads, setAds] = useState([]);
  const [status, setStatus] = useState('all');
  const [loading, setLoading] = useState(true);
  const [showCreateModal, setShowCreateModal] = useState(false);
  const [selectedAd, setSelectedAd] = useState(null);
  const [error, setError] = useState(null);

  const getPlacementLabel = (ad) => {
    const placements = [];
    if (ad.placementFeeds) placements.push('Feeds');
    if (ad.placementReels) placements.push('Reels');
    if (ad.placementStories) placements.push('Stories');
    if (ad.placementSearch) placements.push('Search');
    return placements.length ? placements.join(', ') : '—';
  };

  const loadAds = async () => {
    setLoading(true);
    setError(null);
    try {
      const endpoint = status === 'all' ? '/admin/ads' : `/admin/ads?status=${status}`;
      const data = await api.get(endpoint);
      setAds(data.data?.ads || []);
    } catch (err) {
      console.error('Failed to load ads:', err);
      setError(`Failed to load advertisements: ${  err.message}`);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAds();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [status]);

  const toggleAdStatus = async (adId, newStatus) => {
    try {
      await api.post(`/admin/ads/${adId}/toggle`, { status: newStatus });
      loadAds();
    } catch (err) {
      console.error('Toggle failed:', err);
      alert(`Failed to toggle ad status: ${  err.message}`);
    }
  };

  const moderateAd = async (adId, action, notes) => {
    try {
      const body = { action };
      if (action === 'reject') {
        body.rejectionReason = notes;
      } else {
        body.moderationNotes = notes;
      }
      await api.post(`/admin/ads/${adId}/moderate`, body);
      loadAds();
      setSelectedAd(null);
    } catch (err) {
      console.error('Moderation failed:', err);
      alert(`Failed to moderate ad: ${  err.message}`);
    }
  };

  const deleteAd = async (adId) => {
    if (!confirm('Are you sure you want to delete this ad?')) {return;}
    try {
      await api.delete(`/admin/ads/${adId}`);
      loadAds();
    } catch (err) {
      console.error('Delete failed:', err);
      alert(`Failed to delete ad: ${  err.message}`);
    }
  };

  return (
    <div className="page ads-page">
      <header className="page-header">
        <h1>Advertisements</h1>
        <div className="header-actions">
          <select value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="all">All</option>
            <option value="draft">Draft</option>
            <option value="pending_review">Pending Review</option>
            <option value="approved">Approved</option>
            <option value="active">Active</option>
            <option value="paused">Paused</option>
            <option value="rejected">Rejected</option>
          </select>
          <button className="btn-primary" onClick={() => setShowCreateModal(true)}>
            + Create Ad
          </button>
        </div>
      </header>

      {error ? <div className="error-banner">
          <span>{error}</span>
          <button onClick={() => setError(null)}>×</button>
        </div> : null}

      {loading ? (
        <LoadingSpinner />
      ) : (
        <div className="ads-table">
          <table>
            <thead>
              <tr>
                <th>Ad</th>
                <th>Type</th>
                <th>Placements</th>
                <th>Status</th>
                <th>Impressions</th>
                <th>Clicks</th>
                <th>CTR</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {ads.map(ad => (
                <tr key={ad.id}>
                  <td>
                    <div className="ad-info">
                      <strong>{ad.title}</strong>
                    </div>
                  </td>
                  <td><span className="badge">{ad.adType || ad.ad_type}</span></td>
                  <td>{getPlacementLabel(ad)}</td>
                  <td>
                    <span className={`status-badge ${ad.status}`}>
                      {ad.status}
                    </span>
                  </td>
                  <td>{(ad.totalImpressions || ad.total_impressions || 0).toLocaleString()}</td>
                  <td>{(ad.totalClicks || ad.total_clicks || 0).toLocaleString()}</td>
                  <td>
                    {(() => {
                      const impressions = ad.totalImpressions || ad.total_impressions || 0;
                      const clicks = ad.totalClicks || ad.total_clicks || 0;
                      return impressions > 0 
                        ? `${((clicks / impressions) * 100).toFixed(2)}%`
                        : '0%';
                    })()}
                  </td>
                  <td>
                    <div className="table-actions">
                      {ad.status === 'pending_review' && (
                        <button 
                          className="btn-small"
                          onClick={() => setSelectedAd(ad)}
                        >
                          Review
                        </button>
                      )}
                      {ad.status === 'active' && (
                        <button 
                          className="btn-small"
                          onClick={() => toggleAdStatus(ad.id, 'paused')}
                        >
                          Pause
                        </button>
                      )}
                      {ad.status === 'paused' && (
                        <button 
                          className="btn-small"
                          onClick={() => toggleAdStatus(ad.id, 'active')}
                        >
                          Activate
                        </button>
                      )}
                      <button 
                        className="btn-small btn-danger"
                        onClick={() => deleteAd(ad.id)}
                      >
                        Delete
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      
      {showCreateModal ? <CreateAdModal 
          onClose={() => setShowCreateModal(false)}
          onCreated={() => {
            setShowCreateModal(false);
            loadAds();
          }}
        /> : null}
      
      {selectedAd && typeof selectedAd === 'object' ? <Modal onClose={() => setSelectedAd(null)}>
          <h2>Review Ad: {selectedAd.title || ''}</h2>
          <div className="ad-preview">
            {selectedAd.adType === 'sdk' ? (
              <div className="sdk-ad-info">
                <p><strong>SDK Provider:</strong> {selectedAd.sdkProvider || ''}</p>
                <p><strong>Ad Unit ID:</strong> {selectedAd.sdkAdUnitId || ''}</p>
                <p><strong>SDK Config:</strong> {selectedAd.sdkConfig || ''}</p>
              </div>
            ) : (
              (selectedAd.contentUrl || selectedAd.thumbnailUrl) && (
                <img
                  src={selectedAd.contentUrl || selectedAd.thumbnailUrl}
                  alt="Ad preview"
                  className="ad-preview-image"
                />
              )
            )}
            <p><strong>Type:</strong> {selectedAd.adType || ''}</p>
            <p><strong>CTA:</strong> {selectedAd.ctaText || ''} → {selectedAd.ctaUrl || ''}</p>
          </div>
          <div className="modal-actions">
            <button 
              className="btn-success"
              onClick={() => moderateAd(selectedAd.id, 'approve', 'Approved')}
            >
              Approve
            </button>
            <button 
              className="btn-danger"
              onClick={() => moderateAd(selectedAd.id, 'reject', 'Rejected - policy violation')}
            >
              Reject
            </button>
          </div>
        </Modal> : null}
    </div>
  );
}

function CreateAdModal({ onClose, onCreated }) {
  const [formData, setFormData] = useState({
    title: '',
    description: '',
    adType: 'image',
    contentUrl: '',
    sdkProvider: '',
    sdkAdUnitId: '',
    sdkConfig: '{}',
    globalTargeting: true,
    placementFeeds: true,
    placementReels: false,
    placementStories: false,
    placementSearch: false,
    frequencyType: 'manual',
    priority: 5,
    ctaText: 'Learn More',
    ctaUrl: '',
  });
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setLoading(true);
    setError(null);
    try {
      await api.post('/admin/ads', formData);
      alert('Advertisement created successfully!');
      onCreated();
    } catch (err) {
      console.error('Create failed:', err);
      setError(err.message || 'Failed to create advertisement');
    } finally {
      setLoading(false);
    }
  };

  const updateField = (field, value) => {
    setFormData(prev => ({ ...prev, [field]: value }));
  };

  return (
    <Modal onClose={onClose} large>
      <h2>Create New Advertisement</h2>
      {error ? <div className="error-message" style={{ color: '#e74c3c', marginBottom: '16px', padding: '8px', backgroundColor: '#fdecea', borderRadius: '4px' }}>
          {error}
        </div> : null}
      <form onSubmit={handleSubmit} className="ad-form">
        <div className="form-grid">
          <div className="input-group">
            <label>Title *</label>
            <input
              type="text"
              value={formData.title}
              onChange={(e) => updateField('title', e.target.value)}
              required
            />
          </div>
          
          <div className="input-group">
            <label>Ad Type</label>
            <select 
              value={formData.adType}
              onChange={(e) => updateField('adType', e.target.value)}
            >
              <option value="image">Image</option>
              <option value="video">Video</option>
              <option value="sdk">SDK Ad</option>
            </select>
          </div>
          
          <div className="input-group full-width">
            <label>Description</label>
            <textarea
              value={formData.description}
              onChange={(e) => updateField('description', e.target.value)}
              rows={2}
            />
          </div>
          
          {formData.adType !== 'sdk' && (
            <div className="input-group full-width">
              <label>Content URL *</label>
              <input
                type="url"
                value={formData.contentUrl}
                onChange={(e) => updateField('contentUrl', e.target.value)}
                placeholder="https://..."
                required
              />
            </div>
          )}
          
          {formData.adType === 'sdk' && (
            <>
              <div className="input-group">
                <label>SDK Provider *</label>
                <select
                  value={formData.sdkProvider || ''}
                  onChange={(e) => updateField('sdkProvider', e.target.value)}
                  required
                >
                  <option value="">Select Provider</option>
                  <option value="admob">AdMob</option>
                  <option value="meta_audience">Meta Audience Network</option>
                  <option value="unity">Unity Ads</option>
                  <option value="applovin">AppLovin</option>
                  <option value="ironsource">ironSource</option>
                  <option value="vungle">Vungle</option>
                </select>
              </div>
              
              <div className="input-group">
                <label>Ad Unit ID *</label>
                <input
                  type="text"
                  value={formData.sdkAdUnitId || ''}
                  onChange={(e) => updateField('sdkAdUnitId', e.target.value)}
                  placeholder="ca-app-pub-XXXXXXXXXXXXXXXX/XXXXXXXXXX"
                  required
                />
              </div>
              
              <div className="input-group full-width">
                <label>SDK Config (JSON)</label>
                <textarea
                  value={formData.sdkConfig || '{}'}
                  onChange={(e) => updateField('sdkConfig', e.target.value)}
                  placeholder='{"format": "banner", "size": "320x50"}'
                  rows={2}
                />
              </div>
            </>
          )}
          
          <div className="input-group">
            <label>CTA Text</label>
            <input
              type="text"
              value={formData.ctaText}
              onChange={(e) => updateField('ctaText', e.target.value)}
            />
          </div>
          
          <div className="input-group">
            <label>CTA URL</label>
            <input
              type="url"
              value={formData.ctaUrl}
              onChange={(e) => updateField('ctaUrl', e.target.value)}
              placeholder="https://..."
            />
          </div>
          
          <div className="input-group">
            <label>Priority (1-10)</label>
            <input
              type="number"
              value={formData.priority}
              onChange={(e) => updateField('priority', parseInt(e.target.value, 10))}
              min={1}
              max={10}
            />
          </div>
          
          <div className="input-group">
            <label>Placements</label>
            <div className="checkbox-group">
              <label>
                <input
                  type="checkbox"
                  checked={formData.placementFeeds}
                  onChange={(e) => updateField('placementFeeds', e.target.checked)}
                />
                Feeds
              </label>
              <label>
                <input
                  type="checkbox"
                  checked={formData.placementReels}
                  onChange={(e) => updateField('placementReels', e.target.checked)}
                />
                Reels
              </label>
              <label>
                <input
                  type="checkbox"
                  checked={formData.placementStories}
                  onChange={(e) => updateField('placementStories', e.target.checked)}
                />
                Stories
              </label>
              <label>
                <input
                  type="checkbox"
                  checked={formData.placementSearch}
                  onChange={(e) => updateField('placementSearch', e.target.checked)}
                />
                Search
              </label>
            </div>
          </div>
        </div>
        
        <div className="modal-actions">
          <button type="button" className="btn-secondary" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="btn-primary" disabled={loading}>
            {loading ? 'Creating...' : 'Create Ad'}
          </button>
        </div>
      </form>
    </Modal>
  );
}

// Posts Management Page
function PostsPage() {
  const [posts, setPosts] = useState([]);
  const [loading, setLoading] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [error, setError] = useState(null);
  
  // Pagination state
  const [currentCursor, setCurrentCursor] = useState(null);
  const [nextCursor, setNextCursor] = useState(null);
  const [previousCursors, setPreviousCursors] = useState([]);
  const [hasMore, setHasMore] = useState(false);
  const POSTS_PER_PAGE = 20;

  const loadPosts = async (cursor = null) => {
    setLoading(true);
    setError(null);
    try {
      if (!searchQuery.trim()) {
        setPosts([]);
        setHasMore(false);
        setCurrentCursor(null);
        setNextCursor(null);
        setLoading(false);
        return;
      }

      // Use search endpoint with posts type
      const cursorParam = cursor ? `&cursor=${encodeURIComponent(cursor)}` : '';
      const endpoint = `/search?q=${encodeURIComponent(searchQuery)}&type=posts&limit=${POSTS_PER_PAGE}${cursorParam}`;
      
      const data = await api.get(endpoint);
      const searchResults = data.data?.posts || [];
      const pagination = data.data?.pagination || {};
      
      setPosts(searchResults);
      setHasMore(pagination.hasMore || false);
      setNextCursor(pagination.nextCursor || null);
      setCurrentCursor(cursor);
      
      // If navigating forward, save current cursor to history
      if (cursor && cursor !== null) {
        setPreviousCursors(prev => {
          if (!prev.includes(cursor)) {
            return [...prev, cursor];
          }
          return prev;
        });
      }
    } catch (err) {
      if (import.meta.env.DEV) console.error('Failed to load posts:', err);
      setPosts([]);
      setError(`Failed to load posts: ${err.message || 'Unknown error'}`);
      setHasMore(false);
      setNextCursor(null);
    } finally {
      setLoading(false);
    }
  };

  const handleSearch = () => {
    // Reset pagination when new search
    setPreviousCursors([]);
    setCurrentCursor(null);
    setNextCursor(null);
    setHasMore(false);
    loadPosts(null);
  };

  const handleNextPage = () => {
    if (hasMore && nextCursor) {
      loadPosts(nextCursor);
    }
  };

  const handlePreviousPage = () => {
    if (previousCursors.length > 0) {
      const newCursors = [...previousCursors];
      const prevCursor = newCursors.pop();
      setPreviousCursors(newCursors);
      loadPosts(prevCursor);
    } else if (previousCursors.length === 0 && currentCursor !== null) {
      // Go back to first page
      setPreviousCursors([]);
      setCurrentCursor(null);
      loadPosts(null);
    }
  };

  const deletePost = async (postId) => {
    if (!confirm('Are you sure you want to delete this post?')) {return;}
    try {
      await api.delete(`/admin/posts/${postId}`);
      handleSearch(); // Refresh search results after deletion
    } catch (err) {
      console.error('Delete failed:', err);
      alert(`Failed to delete post: ${err.message}`);
    }
  };

  return (
    <div className="page posts-page">
      <header className="page-header">
        <h1>Posts Management</h1>
        <div className="header-actions">
          <input
            type="text"
            placeholder="Search posts by content or author..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && handleSearch()}
            className="search-input"
          />
          <button onClick={handleSearch} disabled={loading} className="btn-primary">
            {loading ? 'Searching...' : 'Search'}
          </button>
        </div>
      </header>
      
      {error ? <div className="alert alert-info" style={{ margin: '20px', padding: '15px', backgroundColor: '#e3f2fd', borderLeft: '4px solid #2196F3' }}>
          <strong>ℹ️ Search-Based Discovery:</strong> Enter a keyword to search posts across the platform. The search will find posts by content and author username.
        </div> : null}
      
      {loading ? (
        <LoadingSpinner />
      ) : posts.length === 0 ? (
        <div className="empty-state" style={{ margin: '40px', textAlign: 'center' }}>
          <p style={{ fontSize: '16px', color: '#666' }}>
            {searchQuery ? '🔍 No posts found matching your search.' : '🔎 Enter a search query to find posts.'}
          </p>
          {!searchQuery && <p style={{ fontSize: '14px', color: '#999', marginTop: '10px' }}>Try searching for keywords, phrases, or author usernames.</p>}
        </div>
      ) : (
        <>
          <div className="posts-table">
            <table>
              <thead>
                <tr>
                  <th>Post Content</th>
                  <th>Author</th>
                  <th>Engagement</th>
                  <th>Created</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {posts.map(post => (
                  <tr key={post.id}>
                    <td>
                      <div className="post-info">
                        <div className="post-text">
                          {post.content?.length > 100 
                            ? `${post.content.substring(0, 100)}...` 
                            : post.content || 'No text content'
                          }
                        </div>
                        {post.media && Array.isArray(post.media) && post.media.length > 0 ? <div className="post-media">
                            <span className="media-count">
                              📎 {post.media.length} media file{post.media.length === 1 ? '' : 's'}
                            </span>
                          </div> : null}
                      </div>
                    </td>
                    <td>
                      <div className="author-info">
                        <strong>@{post.username || post.actor_name || 'Unknown'}</strong>
                      </div>
                    </td>
                    <td>
                      <div className="engagement-stats">
                        <span>❤️ {post.likes_count || 0}</span>
                        <span>💬 {post.comments_count || 0}</span>
                        <span>🔄 {post.shares_count || 0}</span>
                      </div>
                    </td>
                    <td>
                      {post.created_at ? new Date(post.created_at).toLocaleDateString() : 'N/A'}
                    </td>
                    <td>
                      <div className="action-buttons">
                        <button 
                          className="btn-danger btn-small"
                          onClick={() => deletePost(post.id)}
                        >
                          Delete
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {/* Pagination Controls */}
          <div className="pagination-controls" style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', gap: '15px', margin: '30px 0', padding: '20px', backgroundColor: '#f5f5f5', borderRadius: '8px' }}>
            <button 
              onClick={handlePreviousPage}
              disabled={loading || previousCursors.length === 0 && currentCursor === null}
              className="btn-secondary"
              title="Go to previous page"
            >
              ← Previous
            </button>
            
            <div style={{ display: 'flex', alignItems: 'center', gap: '10px', fontSize: '14px', color: '#666' }}>
              <span>Showing <strong>{posts.length}</strong> posts per page</span>
              {hasMore ? <span style={{ color: '#2196F3' }}>• More results available</span> : null}
            </div>
            
            <button 
              onClick={handleNextPage}
              disabled={loading || !hasMore}
              className="btn-secondary"
              title="Go to next page"
            >
              Next →
            </button>
          </div>
        </>
      )}
    </div>
  );
}

// Social Curator Page
function SocialCuratorPage() {
  const [view, setView] = useState('trending'); // trending, user, import
  const [platform, setPlatform] = useState('twitter');
  const [searchQuery, setSearchQuery] = useState('');
  const [location, setLocation] = useState('global');
  const [results, setResults] = useState([]);
  const [selected, setSelected] = useState(new Set());
  const [loading, setLoading] = useState(false);
  const [importing, setImporting] = useState(false);

  const platforms = ['twitter', 'instagram', 'tiktok', 'facebook', 'youtube', 'reddit'];
  const locations = [
    { code: 'global', name: 'Global' },
    { code: 'US', name: 'United States' },
    { code: 'UK', name: 'United Kingdom' },
    { code: 'CA', name: 'Canada' },
    { code: 'AU', name: 'Australia' },
    { code: 'IN', name: 'India' },
    { code: 'BR', name: 'Brazil' },
    { code: 'JP', name: 'Japan' },
  ];

  const searchTrending = async () => {
    if (!searchQuery.trim()) {return;}
    
    setLoading(true);
    try {
      const data = await api.post('/admin/social-media/search/trending', {
        platform,
        query: searchQuery,
        location,
        limit: 100,
        minEngagement: 50
      });
      setResults(data.data?.tweets || []);
      setSelected(new Set());
    } catch (err) {
      console.error('Search failed:', err);
    } finally {
      setLoading(false);
    }
  };

  const searchUser = async (username) => {
    if (!username.trim()) {return;}
    
    setLoading(true);
    try {
      const data = await api.post(`/admin/social-media/search/user/${username}`, {
        platform,
        limit: 100
      });
      setResults(data.data?.tweets || []);
      setSelected(new Set());
    } catch (err) {
      console.error('User search failed:', err);
    } finally {
      setLoading(false);
    }
  };

  const toggleSelect = (id) => {
    const newSelected = new Set(selected);
    if (newSelected.has(id)) {
      newSelected.delete(id);
    } else {
      newSelected.add(id);
    }
    setSelected(newSelected);
  };

  const selectAll = () => {
    if (selected.size === results.length) {
      setSelected(new Set());
    } else {
      setSelected(new Set(results.map((_, i) => i)));
    }
  };

  const importSelected = async () => {
    if (selected.size === 0) {return;}
    
    setImporting(true);
    try {
      const postsToImport = results.filter((_, i) => selected.has(i)).map(post => {
        const mediaItems = Array.isArray(post.media)
          ? post.media
          : Array.isArray(post.mediaUrls)
            ? post.mediaUrls
            : [];

        // For YouTube videos, extract and preserve videoId metadata
        const youtubeVideoId = mediaItems.find(m => m?.type === 'youtube')?.videoId || null;

        return {
          externalId: post.externalId || post.id || `external_${Date.now()}_${Math.random()}`,
          text: post.text || post.content,
          url: post.url,
          author: post.author || post.username,
          media: mediaItems,  // ← Send full media objects to preserve videoId and type info
          videoId: youtubeVideoId,  // ← Also include videoId at top level for convenience
          mediaType: post.mediaType || 'image',
          createdAt: post.createdAt || post.created_at || Date.now(),
        };
      });

      const data = await api.post('/admin/social-media/import/selected', {
        platform,
        posts: postsToImport
      });
      
      alert(`✓ Imported ${data.data.imported}/${data.data.total} posts successfully (${data.data.skipped || 0} duplicates skipped)`);
      setSelected(new Set());
    } catch (err) {
      console.error('Import failed:', err);
      alert(`Import failed: ${  err.message}`);
    } finally {
      setImporting(false);
    }
  };

  return (
    <div className="page curator-page">
      <header className="page-header">
        <h1>Social Media Curator</h1>
        <p>Search and import trending content from social platforms</p>
      </header>

      <div className="curator-controls">
        <div className="control-group">
          <label>Platform</label>
          <select value={platform} onChange={(e) => setPlatform(e.target.value)}>
            {platforms.map(p => (
              <option key={p} value={p}>{typeof p === 'string' ? p.charAt(0).toUpperCase() + p.slice(1) : String(p)}</option>
            ))}
          </select>
        </div>

        <div className="control-group">
          <label>Search Type</label>
          <div className="button-group">
            <button
              className={view === 'trending' ? 'active' : ''}
              onClick={() => setView('trending')}
            >
              Trending
            </button>
            <button
              className={view === 'user' ? 'active' : ''}
              onClick={() => setView('user')}
            >
              User
            </button>
          </div>
        </div>

        {view === 'trending' && (
          <>
            <div className="control-group">
              <label>Location</label>
              <select value={location} onChange={(e) => setLocation(e.target.value)}>
                {locations.map(loc => (
                  <option key={loc.code} value={loc.code}>{loc.name}</option>
                ))}
              </select>
            </div>

            <div className="control-group flex-grow">
              <label>Search Query (hashtag or keyword)</label>
              <div className="search-input-group">
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  onKeyDown={(e) => e.key === 'Enter' && searchTrending()}
                  placeholder="#bitcoin, AI news, etc."
                />
                <button
                  className="btn-primary"
                  onClick={searchTrending}
                  disabled={loading || !searchQuery.trim()}
                >
                  {loading ? 'Searching...' : 'Search'}
                </button>
              </div>
            </div>
          </>
        )}

        {view === 'user' && (
          <div className="control-group flex-grow">
            <label>Username</label>
            <div className="search-input-group">
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                onKeyDown={(e) => e.key === 'Enter' && searchUser(searchQuery)}
                placeholder="@username"
              />
              <button
                className="btn-primary"
                onClick={() => searchUser(searchQuery)}
                disabled={loading || !searchQuery.trim()}
              >
                {loading ? 'Searching...' : 'Search'}
              </button>
            </div>
          </div>
        )}
      </div>

      {results.length > 0 && (
        <>
          <div className="curator-actions">
            <button className="btn-secondary" onClick={selectAll}>
              {selected.size === results.length ? 'Deselect All' : 'Select All'}
            </button>
            <span className="selection-count">
              {selected.size} of {results.length} selected
            </span>
            <button
              className="btn-success"
              onClick={importSelected}
              disabled={selected.size === 0 || importing}
            >
              {importing ? 'Importing...' : `Import ${selected.size} Posts`}
            </button>
          </div>

          <div className="curator-results">
            {results.map((post, index) => (
              <div
                key={index}
                className={`curator-post ${selected.has(index) ? 'selected' : ''}`}
                onClick={() => toggleSelect(index)}
              >
                <div className="post-checkbox">
                  <input
                    type="checkbox"
                    checked={selected.has(index)}
                    onChange={() => {}}
                  />
                </div>
                <div className="post-content">
                  <div className="post-header">
                    <strong>@{post.author || post.username}</strong>
                    <span className="post-meta">
                      {post.engagement || post.likes || 0} likes • {post.retweets || post.shares || 0} shares
                    </span>
                  </div>
                  <p className="post-text">{post.text || post.content}</p>
                  {(() => {
                    const mediaItems = Array.isArray(post.media)
                      ? post.media
                      : Array.isArray(post.mediaUrls)
                        ? post.mediaUrls
                        : [];
                    
                    // Filter to only image/thumbnail media, exclude video URLs
                    const mediaUrls = mediaItems
                      .filter(m => {
                        const type = typeof m === 'string' ? null : m?.type;
                        return type === 'image' || (typeof m === 'string' && !m.includes('youtube.com'));
                      })
                      .map((m) => (typeof m === 'string' ? m : m?.url))
                      .filter(Boolean);

                    if (mediaUrls.length === 0) return null;

                    return (
                    <div className="post-media">
                      {mediaUrls.slice(0, 2).map((url, i) => (
                        <img key={i} src={url} alt="" className="media-thumbnail" onError={(e) => { e.target.style.display = 'none'; }} />
                      ))}
                      {mediaUrls.length > 2 && (
                        <span className="media-more">+{mediaUrls.length - 2} more</span>
                      )}
                    </div>
                    );
                  })()}
                  {typeof post.url === 'string' && post.url ? <a href={post.url} target="_blank" rel="noopener noreferrer" className="post-link">
                      View original →
                    </a> : null}
                </div>
              </div>
            ))}
          </div>
        </>
      )}

      {!loading && results.length === 0 && (
        <div className="empty-state">
          <p>Search for trending content or a specific user to get started</p>
        </div>
      )}
    </div>
  );
}

// ============================================
// ANALYTICS VISUALIZATION COMPONENTS
// ============================================

// Metric Card Component
function MetricCard({ title, value, subtitle, icon }) {
  return (
    <div className="metric-card">
      <div className="metric-icon">{icon}</div>
      <div className="metric-content">
        <h3>{title}</h3>
        <div className="metric-value">{value?.toLocaleString() || 0}</div>
        {subtitle ? <div className="metric-subtitle">{subtitle}</div> : null}
      </div>
    </div>
  );
}

// Simple Bar Chart Component
function BarChart({ data, title, xKey, yKey, color = '#007bff' }) {
  if (!data || data.length === 0) return <p>No data available</p>;

  const maxValue = Math.max(...data.map(item => item[yKey]));
  
  return (
    <div className="chart-container">
      <h4>{title}</h4>
      <div className="bar-chart">
        {data.map((item, index) => (
          <div key={index} className="bar-item">
            <div className="bar-label">{item[xKey]}</div>
            <div className="bar-container">
              <div 
                className="bar" 
                style={{
                  width: `${(item[yKey] / maxValue) * 100}%`,
                  backgroundColor: color
                }}
              >
                <span className="bar-value">{item[yKey]}</span>
              </div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

// Simple Pie Chart Component
function PieChart({ data, title }) {
  if (!data || Object.keys(data).length === 0) return <p>No data available</p>;

  const total = Object.values(data).reduce((sum, value) => sum + value, 0);
  const colors = ['#007bff', '#28a745', '#ffc107', '#dc3545', '#6f42c1', '#fd7e14'];
  
  let currentAngle = 0;
  const slices = Object.entries(data).map(([key, value], index) => {
    const percentage = (value / total) * 100;
    const angle = (value / total) * 360;
    const startAngle = currentAngle;
    currentAngle += angle;
    
    return {
      key,
      value,
      percentage: percentage.toFixed(1),
      startAngle,
      angle,
      color: colors[index % colors.length]
    };
  });

  return (
    <div className="chart-container">
      <h4>{title}</h4>
      <div className="pie-chart-container">
        <div className="pie-chart">
          {slices.map((slice, index) => (
            <div 
              key={index}
              className="pie-slice"
              style={{
                background: `conic-gradient(${slice.color} ${slice.startAngle}deg ${slice.startAngle + slice.angle}deg, transparent ${slice.startAngle + slice.angle}deg)`
              }}
            />
          ))}
        </div>
        <div className="pie-legend">
          {slices.map((slice, index) => (
            <div key={index} className="legend-item">
              <div className="legend-color" style={{ backgroundColor: slice.color }}></div>
              <span>{slice.key}: {slice.value} ({slice.percentage}%)</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

// Overview Analytics Component
function OverviewAnalytics({ data }) {
  if (!data) return <p>No overview data available</p>;

  return (
    <div className="analytics-overview">
      <div className="metrics-grid">
        <MetricCard 
          title="Total Users" 
          value={data.totalUsers} 
          icon="👥"
        />
        <MetricCard 
          title="Total Posts" 
          value={data.totalPosts} 
          icon="📝"
        />
        <MetricCard 
          title="Total Messages" 
          value={data.totalMessages} 
          icon="💬"
        />
        <MetricCard 
          title="Total Reels" 
          value={data.totalReels} 
          icon="🎥"
        />
        <MetricCard 
          title="Active Stories" 
          value={data.activeStories} 
          icon="📖"
        />
      </div>
    </div>
  );
}

// User Growth Analytics Component
function UserGrowthAnalytics({ data }) {
  if (!data) return <p>No user growth data available</p>;

  return (
    <div className="analytics-growth">
      <div className="metrics-grid">
        <MetricCard 
          title="New Users" 
          value={data.newUsers} 
          subtitle={`in ${data.period}`}
          icon="📈"
        />
      </div>
      
      {data.daily && data.daily.length > 0 ? <BarChart 
          data={data.daily}
          title="Daily User Registrations"
          xKey="date"
          yKey="count"
          color="#28a745"
        /> : null}
    </div>
  );
}

// Engagement Analytics Component
function EngagementAnalytics({ data }) {
  if (!data) return <p>No engagement data available</p>;

  const engagementData = {
    'Likes': data.likes || 0,
    'Comments': data.comments || 0,
    'Shares': data.shares || 0,
    'Posts': data.posts || 0,
    'Reels': data.reels || 0
  };

  return (
    <div className="analytics-engagement">
      <div className="metrics-grid">
        <MetricCard 
          title="Total Engagements" 
          value={data.totalEngagements} 
          subtitle={`in ${data.period}`}
          icon="❤️"
        />
        <MetricCard 
          title="Engagement Rate" 
          value={data.engagementRate} 
          subtitle="engagements per content"
          icon="📊"
        />
      </div>
      
      <div className="charts-grid">
        <PieChart 
          data={engagementData}
          title="Engagement Breakdown"
        />
      </div>
    </div>
  );
}

// Top Content Analytics Component
function TopContentAnalytics({ data }) {
  if (!data || !data.content) return <p>No content data available</p>;

  return (
    <div className="analytics-content">
      <div className="content-type-selector">
        <span>Showing: {data.type || 'posts'}</span>
      </div>
      
      <div className="top-content-list">
        {data.content ? data.content.map((item, index) => (
          <div key={item.id || index} className="content-item">
            <div className="content-rank">#{index + 1}</div>
            <div className="content-info">
              <div className="content-author">
                @{item.username || item.name || 'Unknown'}
              </div>
              <div className="content-text">
                {item.content || item.caption || 'No content'}
              </div>
              <div className="content-stats">
                <span>❤️ {item.likes_count || 0}</span>
                <span>💬 {item.comments_count || 0}</span>
                <span>🔄 {item.shares_count || 0}</span>
                {item.views_count ? <span>👁️ {item.views_count}</span> : null}
                <span className="engagement-score">Score: {item.engagement_score || 0}</span>
              </div>
            </div>
          </div>
        )) : null}
      </div>
    </div>
  );
}

// Retention Analytics Component
function RetentionAnalytics({ data }) {
  if (!data || !data.retention) return <p>No retention data available</p>;

  return (
    <div className="analytics-retention">
      <div className="retention-metrics">
        {data.retention ? data.retention.map((cohort) => (
          <div key={cohort.day} className="retention-card">
            <h4>{cohort.day} Day Retention</h4>
            <div className="retention-rate">{cohort.retentionRate}%</div>
            <div className="retention-details">
              <span>Cohort: {cohort.cohortSize} users</span>
              <span>Active: {cohort.activeUsers} users</span>
            </div>
          </div>
        )) : null}
      </div>
    </div>
  );
}

// Analytics Page
function AnalyticsPage() {
  const [analytics, setAnalytics] = useState(null);
  const [loading, setLoading] = useState(true);
  const [activeTab, setActiveTab] = useState('overview');

  const loadAnalytics = async () => {
    setLoading(true);
    try {
      const endpoint = activeTab === 'overview' 
        ? '/admin/analytics/overview'
        : `/admin/analytics/${activeTab}`;
      const data = await api.get(endpoint);
      setAnalytics(data.data);
    } catch (err) {
      console.error('Failed to load analytics:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAnalytics();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeTab]);

  const tabs = [
    { id: 'overview', label: 'Overview' },
    { id: 'users', label: 'User Growth' },
    { id: 'engagement', label: 'Engagement' },
    { id: 'content', label: 'Top Content' },
    { id: 'retention', label: 'Retention' },
  ];

  const renderAnalyticsContent = () => {
    if (!analytics) return <p>No analytics data available.</p>;

    switch (activeTab) {
      case 'overview':
        return <OverviewAnalytics data={analytics} />;
      case 'users':
        return <UserGrowthAnalytics data={analytics} />;
      case 'engagement':
        return <EngagementAnalytics data={analytics} />;
      case 'content':
        return <TopContentAnalytics data={analytics} />;
      case 'retention':
        return <RetentionAnalytics data={analytics} />;
      default:
        return <p>Analytics data: {JSON.stringify(analytics, null, 2)}</p>;
    }
  };

  return (
    <div className="page analytics-page">
      <header className="page-header">
        <h1>Analytics</h1>
        <button className="btn-secondary" onClick={() => api.get('/admin/analytics/export')}>
          Export Report
        </button>
      </header>
      
      <div className="tabs">
        {tabs.map(tab => (
          <button
            key={tab.id}
            className={`tab ${activeTab === tab.id ? 'active' : ''}`}
            onClick={() => setActiveTab(tab.id)}
          >
            {tab.label}
          </button>
        ))}
      </div>
      
      {loading ? (
        <LoadingSpinner />
      ) : (
        <div className="analytics-content">
          {renderAnalyticsContent()}
        </div>
      )}
    </div>
  );
}

// Admin Users Page
function AdminUsersPage() {
  const [admins, setAdmins] = useState([]);
  const [loading, setLoading] = useState(true);
  const [showAddModal, setShowAddModal] = useState(false);

  const loadAdmins = async () => {
    try {
      const data = await api.get('/admin/admins');
      setAdmins(data.data?.admins || []);
    } catch (err) {
      console.error('Failed to load admins:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAdmins();
  }, []);

  const deleteAdmin = async (adminId) => {
    if (!confirm('Are you sure you want to remove this admin?')) {return;}
    try {
      await api.delete(`/admin/admins/${adminId}`);
      loadAdmins();
    } catch (err) {
      console.error('Delete failed:', err);
    }
  };

  return (
    <div className="page admins-page">
      <header className="page-header">
        <h1>Admin Users</h1>
        <button className="btn-primary" onClick={() => setShowAddModal(true)}>
          + Add Admin
        </button>
      </header>
      
      {loading ? (
        <LoadingSpinner />
      ) : (
        <div className="admins-grid">
          {admins.map(admin => (
            <div key={admin.id} className="admin-card">
              <div className="admin-avatar">
                {admin.avatarUrl ? (
                  <img src={admin.avatarUrl} alt={admin.name} />
                ) : (
                  <span>{admin.name?.[0] || 'A'}</span>
                )}
              </div>
              <div className="admin-info">
                <h4>{admin.name || admin.username}</h4>
                <span className="username">@{admin.username}</span>
                <span className={`role-badge ${admin.role}`}>{admin.role}</span>
              </div>
              <div className="admin-permissions">
                {Array.isArray(admin.permissions) && admin.permissions.slice(0, 3).map(p => (
                  <span key={p} className="permission-tag">{p}</span>
                ))}
                {Array.isArray(admin.permissions) && admin.permissions.length > 3 && (
                  <span className="permission-tag">+{admin.permissions.length - 3} more</span>
                )}
              </div>
              {admin.role !== 'super_admin' && (
                <button 
                  className="btn-small btn-danger"
                  onClick={() => deleteAdmin(admin.id)}
                >
                  Remove
                </button>
              )}
            </div>
          ))}
        </div>
      )}
      
      {showAddModal ? <AddAdminModal 
          onClose={() => setShowAddModal(false)}
          onAdded={() => {
            setShowAddModal(false);
            loadAdmins();
          }}
        /> : null}
    </div>
  );
}

function AddAdminModal({ onClose, onAdded }) {
  const [userId, setUserId] = useState('');
  const [role, setRole] = useState('moderator');
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setLoading(true);
    try {
      await api.post('/admin/admins', { userId, role });
      onAdded();
    } catch (err) {
      console.error('Add failed:', err);
    } finally {
      setLoading(false);
    }
  };

  return (
    <Modal onClose={onClose}>
      <h2>Add New Admin</h2>
      <form onSubmit={handleSubmit}>
        <div className="input-group">
          <label>User ID</label>
          <input
            type="text"
            value={userId}
            onChange={(e) => setUserId(e.target.value)}
            placeholder="user_abc123"
            required
          />
        </div>
        <div className="input-group">
          <label>Role</label>
          <select value={role} onChange={(e) => setRole(e.target.value)}>
            <option value="moderator">Moderator</option>
            <option value="admin">Admin</option>
          </select>
        </div>
        <div className="modal-actions">
          <button type="button" className="btn-secondary" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="btn-primary" disabled={loading}>
            {loading ? 'Adding...' : 'Add Admin'}
          </button>
        </div>
      </form>
    </Modal>
  );
}

// Removed duplicate UsersPage function (already defined at line 535)

// Audit Logs Page
function AuditLogsPage() {
  const [logs, setLogs] = useState([]);
  const [loading, setLoading] = useState(true);
  const [filter, setFilter] = useState('');

  const loadLogs = async () => {
    setLoading(true);
    try {
      const endpoint = filter 
        ? `/admin/audit-logs?actionType=${filter}`
        : '/admin/audit-logs';
      const data = await api.get(endpoint);
      setLogs(data.data?.logs || []);
    } catch (err) {
      console.error('Failed to load logs:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadLogs();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filter]);

  const actionTypes = [
    'create_admin', 'update_admin', 'delete_admin',
    'create_ad', 'approve_ad', 'reject_ad', 'delete_ad',
    'ban_user', 'verify_user', 'delete_post', 'resolve_report'
  ];

  return (
    <div className="page audit-page">
      <header className="page-header">
        <h1>Audit Logs</h1>
        <select value={filter} onChange={(e) => setFilter(e.target.value)}>
          <option value="">All Actions</option>
          {actionTypes.map(type => (
            <option key={type} value={type}>{type.replace(/_/g, ' ')}</option>
          ))}
        </select>
      </header>
      
      {loading ? (
        <LoadingSpinner />
      ) : (
        <div className="logs-table">
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>Admin</th>
                <th>Action</th>
                <th>Target</th>
                <th>Details</th>
              </tr>
            </thead>
            <tbody>
              {logs.map(log => (
                <tr key={log.id}>
                  <td>{new Date(log.createdAt * 1000).toLocaleString()}</td>
                  <td>
                    <div className="admin-cell">
                      <strong>{log.adminName || log.adminUsername}</strong>
                    </div>
                  </td>
                  <td>
                    <span className={`action-badge ${log.actionType}`}>
                      {typeof log.actionType === 'string' ? log.actionType.replace(/_/g, ' ') : String(log.actionType)}
                    </span>
                  </td>
                  <td>{log.targetType} #{log.targetId?.slice(-8)}</td>
                  <td className="details-cell">
                    {typeof log.details === 'string' && log.details ? <code>{log.details.slice(0, 50)}...</code> : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

// Cache Management Page
function CacheManagementPage() {
  const [stats, setStats] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [clearing, setClearing] = useState(false);
  const [lastRefresh, setLastRefresh] = useState(new Date());

  useEffect(() => {
    fetchCacheStats();
    // Auto-refresh every 5 seconds
    const interval = setInterval(fetchCacheStats, 5000);
    return () => clearInterval(interval);
  }, []);

  const fetchCacheStats = async () => {
    try {
      setError(null);
      const data = await api.get('/admin/cache/stats');
      setStats(data.data || {});
      setLastRefresh(new Date());
    } catch (err) {
      setError(err.message);
      console.error('Failed to fetch cache stats:', err);
    } finally {
      setLoading(false);
    }
  };

  const handleClearCache = async () => {
    if (!confirm('Are you sure you want to clear the entire cache? This may temporarily increase database load.')) {
      return;
    }

    setClearing(true);
    try {
      await api.post('/admin/cache/clear', {});
      alert('Cache cleared successfully!');
      await fetchCacheStats();
    } catch (err) {
      alert(`Failed to clear cache: ${  err.message}`);
      console.error('Clear cache error:', err);
    } finally {
      setClearing(false);
    }
  };

  return (
    <div className="page cache-management-page">
      <header className="page-header">
        <h1>Cache Management</h1>
        <div className="header-actions">
          <span className="last-refresh">Last updated: {lastRefresh.toLocaleTimeString()}</span>
          <button 
            className="btn-primary" 
            onClick={fetchCacheStats}
            disabled={loading}
          >
            🔄 Refresh
          </button>
        </div>
      </header>

      {loading && !stats ? (
        <LoadingSpinner />
      ) : error ? (
        <div className="error-message">
          <strong>Error:</strong> {error}
        </div>
      ) : !stats ? (
        <div className="error-message">Unable to load cache statistics</div>
      ) : (
        <>
          <div className="cache-stats-grid">
            <div className="stat-card">
              <div className="stat-label">Total Requests</div>
              <div className="stat-value">{(stats.hits || 0) + (stats.misses || 0)}</div>
              <div className="stat-help">Total cache queries</div>
            </div>

            <div className="stat-card">
              <div className="stat-label">Cache Hits</div>
              <div className="stat-value">{stats.hits || 0}</div>
              <div className="stat-help">Successful cache retrievals</div>
            </div>

            <div className="stat-card">
              <div className="stat-label">Cache Misses</div>
              <div className="stat-value">{stats.misses || 0}</div>
              <div className="stat-help">Required database queries</div>
            </div>

            <div className="stat-card">
              <div className="stat-label">Hit Rate</div>
              <div className="stat-value" style={{ color: (stats.hitRate || 0) >= 0.7 ? '#4caf50' : (stats.hitRate || 0) >= 0.5 ? '#ff9800' : '#f44336' }}>
                {(((stats.hitRate || 0) * 100).toFixed(1))}%
              </div>
              <div className="stat-help">Percentage of cache hits</div>
            </div>

            <div className="stat-card">
              <div className="stat-label">Invalidations</div>
              <div className="stat-value">{stats.invalidations || 0}</div>
              <div className="stat-help">Times cache was cleared</div>
            </div>

            <div className="stat-card">
              <div className="stat-label">Memory Used</div>
              <div className="stat-value">{stats.size || 0} items</div>
              <div className="stat-help">Cached entries in memory</div>
            </div>
          </div>

          <div className="cache-actions">
            <section className="settings-section">
              <h3>Cache Control</h3>
              <div className="setting-item">
                <label>Force Clear Cache</label>
                <p className="setting-help">Remove all cached data and force fresh database queries</p>
                <button 
                  className="btn-danger" 
                  onClick={handleClearCache}
                  disabled={clearing}
                >
                  {clearing ? 'Clearing...' : '🗑️ Clear Cache'}
                </button>
              </div>
            </section>

            <section className="settings-section">
              <h3>Cache Performance</h3>
              <div className="setting-item">
                <label>Target Hit Rate</label>
                <p className="setting-help">Optimal: 70-85% (Higher = More efficient)</p>
              </div>
              <div className="setting-item">
                <label>Current Hit Rate</label>
                <div className="hit-rate-bar">
                  <div 
                    className="hit-rate-fill" 
                    style={{ width: `${(stats.hitRate || 0) * 100}%` }}
                  ></div>
                </div>
                <p className="setting-help">{((stats.hitRate || 0) * 100).toFixed(1)}% of queries served from cache</p>
              </div>
            </section>

            <section className="settings-section">
              <h3>Cache Configuration</h3>
              <div className="setting-item">
                <label>Default TTL</label>
                <p className="setting-help">60 seconds - Most data expires after 1 minute</p>
              </div>
              <div className="setting-item">
                <label>Max Cache Size</label>
                <p className="setting-help">5000 items - Auto-cleanup when limit reached</p>
              </div>
              <div className="setting-item">
                <label>Invalidation Strategy</label>
                <p className="setting-help">Tag-based invalidation for related data</p>
              </div>
            </section>
          </div>
        </>
      )}
    </div>
  );
}

// Settings Page
function SettingsPage() {
  const [exporting, setExporting] = useState(false);

  const exportData = async () => {
    if (!confirm('Export full database? This may take a while.')) {return;}
    
    setExporting(true);
    try {
      const data = await api.get('/admin/export/all');
      const blob = new Blob([JSON.stringify(data.data, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `xora-export-${Date.now()}.json`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      alert('Export complete!');
    } catch (err) {
      if (import.meta.env.DEV) console.error('[Admin] Export failed:', err);
      alert(`Export failed: ${  err.message}`);
    } finally {
      setExporting(false);
    }
  };

  return (
    <div className="page settings-page">
      <header className="page-header">
        <h1>Settings</h1>
      </header>
      
      <div className="settings-sections">
        <section className="settings-section">
          <h3>API Configuration</h3>
          <div className="setting-item">
            <label>API Base URL</label>
            <input type="text" value={API_BASE} readOnly />
          </div>
        </section>
        
        <section className="settings-section">
          <h3>Data Management</h3>
          <div className="setting-item">
            <label>Full Database Export</label>
            <button 
              className="btn-secondary" 
              onClick={exportData}
              disabled={exporting}
            >
              {exporting ? 'Exporting...' : 'Export All Data'}
            </button>
            <p className="setting-help">Export the entire database as JSON (Super Admin only)</p>
          </div>
        </section>
        
        <section className="settings-section">
          <h3>Security</h3>
          <div className="setting-item">
            <label>Two-Factor Authentication</label>
            <button className="btn-secondary">Configure 2FA</button>
          </div>
          <div className="setting-item">
            <label>Active Sessions</label>
            <button className="btn-secondary">View Sessions</button>
          </div>
        </section>
        
        <section className="settings-section">
          <h3>Notifications</h3>
          <div className="setting-item">
            <label>Email Alerts</label>
            <input type="checkbox" defaultChecked />
          </div>
          <div className="setting-item">
            <label>New Report Notifications</label>
            <input type="checkbox" defaultChecked />
          </div>
        </section>
      </div>
    </div>
  );
}

// Utility Components
function LoadingSpinner() {
  return (
    <div className="loading-spinner">
      <div className="spinner"></div>
      <span>Loading...</span>
    </div>
  );
}

function Modal({ children, onClose, large }) {
  return (
    <div className="modal-overlay" onClick={onClose}>
      <div 
        className={`modal ${large ? 'modal-large' : ''}`} 
        onClick={(e) => e.stopPropagation()}
      >
        <button className="modal-close" onClick={onClose}>×</button>
        {children}
      </div>
    </div>
  );
}

// Main App
function App() {
  const [user, setUser] = useState(null);
  const [currentPage, setCurrentPage] = useState('dashboard');
  const [loading, setLoading] = useState(true);
  const wsRef = useRef(null);
  const reconnectTimeoutRef = useRef(null);
  const pingIntervalRef = useRef(null);
  const reconnectAttemptsRef = useRef(0);
  const maxReconnectAttempts = 5;

  const handlePageChange = (page) => {
    console.log('Changing page from', currentPage, 'to', page);
    setCurrentPage(page);
  };

  useEffect(() => {
    console.log('Current page changed to:', currentPage);
  }, [currentPage]);

  // Define handleLogout before useEffect (avoid hoisting issues)
  const handleLogout = useCallback(() => {
    // Only try to logout via API if we have a CSRF token (meaning we have a session)
    const csrfToken = localStorage.getItem('xora_csrf_token');
    if (csrfToken) {
      api.post('/auth/logout').catch((err) => {
        if (import.meta.env.DEV) console.error('[Admin] Logout API call failed:', err);
      });
    }
    api.setToken(null);
    localStorage.removeItem('xora_csrf_token');
    localStorage.removeItem('xora_refresh_token_fallback');
    setUser(null);
  }, []);

  // WebSocket connection handler
  const connectWebSocket = useCallback(() => {
    if (!user || !user.id) {
      if (import.meta.env.DEV) console.log('[Admin] Skipping WebSocket - no user');
      return;
    }

    // Check if already connected or connecting
    if (wsRef.current && (wsRef.current.readyState === WebSocket.CONNECTING || wsRef.current.readyState === WebSocket.OPEN)) {
      if (import.meta.env.DEV) console.log('[Admin] WebSocket already connected/connecting');
      return;
    }

    try {
      // Use production API URL for WebSocket
      const wsUrl = `${API_BASE.replace('http://', 'ws://').replace('https://', 'wss://')}/notifications/stream?userId=${user.id}`;
      if (import.meta.env.DEV) console.log('[Admin] Connecting WebSocket to:', wsUrl);

      const ws = new WebSocket(wsUrl);
      wsRef.current = ws;

      ws.onopen = () => {
        if (wsRef.current !== ws) return;
        if (import.meta.env.DEV) console.log('[Admin] WebSocket connected');
        reconnectAttemptsRef.current = 0;

        // Send ping every 30 seconds to keep connection alive
        pingIntervalRef.current = setInterval(() => {
          if (ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ type: 'ping' }));
          }
        }, 30000);
      };

      ws.onmessage = (event) => {
        if (wsRef.current !== ws) return;
        try {
          const data = JSON.parse(event.data);

          // Ignore pong responses
          if (data.type === 'pong') return;

          if (import.meta.env.DEV) console.log('[Admin] WebSocket message:', data);

          if (data.type === 'notification' && data.data?.type === 'report') {
            // Show browser notification if permitted
            if (Notification.permission === 'granted') {
              new Notification('New Report', {
                body: data.data.text || 'A new report has been submitted',
                icon: '/favicon.ico',
              });
            }
          }
        } catch (e) {
          if (import.meta.env.DEV) console.error('[Admin] WebSocket message error:', e);
        }
      };

      ws.onerror = (e) => {
        if (wsRef.current !== ws) return;
        if (import.meta.env.DEV) console.error('[Admin] WebSocket error:', e?.message || 'Connection error');
      };

      ws.onclose = () => {
        if (wsRef.current !== ws) return;
        if (import.meta.env.DEV) console.log('[Admin] WebSocket closed');

        // Clear ping interval
        if (pingIntervalRef.current) {
          clearInterval(pingIntervalRef.current);
          pingIntervalRef.current = null;
        }

        // Attempt reconnect with exponential backoff (5s, 10s, 20s, 40s, 60s)
        if (reconnectAttemptsRef.current < maxReconnectAttempts) {
          const delay = Math.min(5000 * Math.pow(2, reconnectAttemptsRef.current), 60000);
          if (import.meta.env.DEV) console.log(`[Admin] WebSocket reconnecting in ${delay / 1000}s...`);

          reconnectTimeoutRef.current = setTimeout(() => {
            reconnectAttemptsRef.current++;
            connectWebSocket();
          }, delay);
        } else {
          if (import.meta.env.DEV) console.log('[Admin] Max WebSocket reconnect attempts reached');
        }
      };
    } catch (e) {
      if (import.meta.env.DEV) console.error('[Admin] WebSocket initialization error:', e);

      // Attempt reconnect on connection failure
      if (reconnectAttemptsRef.current < maxReconnectAttempts) {
        const delay = Math.min(5000 * Math.pow(2, reconnectAttemptsRef.current), 60000);
        if (import.meta.env.DEV) console.log(`[Admin] WebSocket retry in ${delay / 1000}s...`);

        reconnectTimeoutRef.current = setTimeout(() => {
          reconnectAttemptsRef.current++;
          connectWebSocket();
        }, delay);
      }
    }
  }, [user]);

  // WebSocket effect - reconnect when user changes
  useEffect(() => {
    connectWebSocket();

    return () => {
      // Clear reconnect timeout
      if (reconnectTimeoutRef.current) {
        clearTimeout(reconnectTimeoutRef.current);
      }

      // Clear ping interval
      if (pingIntervalRef.current) {
        clearInterval(pingIntervalRef.current);
        pingIntervalRef.current = null;
      }

      // Close WebSocket
      if (wsRef.current) {
        wsRef.current.close();
        wsRef.current = null;
      }
    };
  }, [user, connectWebSocket]);

  const checkAuth = useCallback(async () => {
    // Token is now in httpOnly cookies (managed by backend)
    // Just check if backend session is valid
    try {
      const data = await api.get('/auth/me');
      setUser(data?.data || null);
      setLoading(false);
    } catch (err) {
      if (import.meta.env.DEV) console.error('[Admin] Auth check failed:', err);
      // On any auth check failure, logout immediately - no retries
      // The 401 will trigger refresh automatically on next API call if needed
      handleLogout();
      setLoading(false);
    }
  }, [handleLogout]);

  // Single auth init effect - runs once on mount
  useEffect(() => {
    // Set up auto-logout on 401 errors
    api.onUnauthorized = handleLogout;
    
    // Check if we have a valid session on app load
    checkAuth();

    return () => {
      api.onUnauthorized = null;
    };
  }, [handleLogout]);

  const renderPage = () => {
    switch (currentPage) {
      case 'dashboard': return <DashboardPage setCurrentPage={handlePageChange} />;
      case 'reports': return <ReportsPage />;
      case 'users': return <UsersPage />;
      case 'ads': return <AdsPage />;
      case 'posts': return <PostsPage />;
      case 'curator': return <SocialCuratorPage />;
      case 'analytics': return <AnalyticsPage />;
      case 'admins': return <AdminUsersPage />;
      case 'audit': return <AuditLogsPage />;
      case 'cache': return <CacheManagementPage />;
      case 'settings': return <SettingsPage />;
      default: return <DashboardPage setCurrentPage={handlePageChange} />;
    }
  };

  if (loading) {
    return (
      <div className="app-loading">
        <LoadingSpinner />
      </div>
    );
  }

  if (!user) {
    return <LoginScreen onLogin={setUser} />;
  }

  return (
    <AuthContext.Provider value={{ user }}>
      <div className="app">
        <Sidebar 
          currentPage={currentPage}
          setCurrentPage={handlePageChange}
          user={user}
          onLogout={handleLogout}
        />
        <main className="main-content">
          {renderPage()}
        </main>
      </div>
    </AuthContext.Provider>
  );
}

export default App;
