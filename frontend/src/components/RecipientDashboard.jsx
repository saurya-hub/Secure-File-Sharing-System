import { useCallback, useEffect, useMemo, useState } from 'react';
import Logo from './Logo';
import PasswordInput from './PasswordInput';
import PasswordStrengthMeter from './PasswordStrengthMeter';
import {
  IconArrowRight,
  IconBell,
  IconCheck,
  IconDashboard,
  IconDownloadLimit,
  IconFile,
  IconLock,
  IconLogOut,
  IconRevoke,
  IconSearch,
  IconShare,
  IconShield,
  IconUser,
} from './Icons';
import { api } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import { base64ToBytes, triggerBrowserDownload } from '../utils/crypto';
import { formatBytes, formatDateTime, formatExpiryRemaining, statusLabel } from '../utils/format';
import { USERNAME_REGEX, evaluatePasswordStrength } from '../utils/password';

const NAV_ITEMS = [
  { id: 'dashboard', label: 'Dashboard', icon: IconDashboard },
  { id: 'shared', label: 'Shared With Me', icon: IconShare },
  { id: 'downloaded', label: 'Downloaded Files', icon: IconDownloadLimit },
  { id: 'notifications', label: 'Notifications', icon: IconBell },
  { id: 'profile', label: 'Profile', icon: IconUser },
];

export default function RecipientDashboard({ onGoHome, onOpenShare }) {
  const { user, logout, updateUserSession } = useAuth();
  const { notify } = useToast();

  const [activeTab, setActiveTab] = useState('dashboard');
  const [data, setData] = useState({
    sharedWithMe: [],
    downloadedFiles: [],
    notifications: [],
    stats: {},
    recentLogs: [],
  });
  const [loading, setLoading] = useState(true);
  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [downloadingId, setDownloadingId] = useState(null);
  const [downloadError, setDownloadError] = useState('');

  // Manual link / access request
  const [linkInput, setLinkInput] = useState('');
  const [reqToken, setReqToken] = useState('');
  const [reqMessage, setReqMessage] = useState('');
  const [reqSubmitting, setReqSubmitting] = useState(false);

  // Profile tab
  const [profileForm, setProfileForm] = useState({
    fullName: user?.fullName || '',
    username: user?.username || '',
  });
  const [profileSaving, setProfileSaving] = useState(false);
  const [profileMsg, setProfileMsg] = useState('');
  const [profileErr, setProfileErr] = useState('');

  const [pwForm, setPwForm] = useState({
    currentPassword: '',
    newPassword: '',
    confirmPassword: '',
  });
  const [pwSaving, setPwSaving] = useState(false);
  const [pwMsg, setPwMsg] = useState('');
  const [pwErr, setPwErr] = useState('');

  useEffect(() => {
    setProfileForm({
      fullName: user?.fullName || '',
      username: user?.username || '',
    });
  }, [user?.fullName, user?.username]);

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.recipientDashboard();
      setData({
        sharedWithMe: res.sharedWithMe || [],
        downloadedFiles: res.downloadedFiles || [],
        notifications: res.notifications || [],
        stats: res.stats || {},
        recentLogs: res.recentLogs || [],
      });
    } catch (err) {
      notify({ title: 'Could not load dashboard', message: err.message, type: 'error' });
    } finally {
      setLoading(false);
    }
  }, [notify]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const filteredShares = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return data.sharedWithMe.filter((item) => {
      if (statusFilter && item.status !== statusFilter) return false;
      if (!q) return true;
      return (
        (item.fileName || '').toLowerCase().includes(q) ||
        (item.ownerName || '').toLowerCase().includes(q)
      );
    });
  }, [data.sharedWithMe, searchQuery, statusFilter]);

  /**
   * Direct download with strict backend verification:
   * - Recipient authentication (JWT)
   * - Recipient permission (recipient_id)
   * - Link validity
   * - Expiry date
   * - Remaining download limit
   * - Access revocation status
   */
  const handleDownload = async (item) => {
    setDownloadError('');
    setDownloadingId(item.id);
    try {
      // If passcode is required, navigate to ShareLanding so the recipient can enter it.
      if (item.hasPasscode) {
        onOpenShare(`/share/${item.token}`);
        return;
      }

      const res = await api.downloadPublicShare(item.token, '');
      if (res.decrypted && res.dataBase64) {
        const plainBytes = base64ToBytes(res.dataBase64);
        triggerBrowserDownload(plainBytes, res.fileName, res.mimeType);
      } else {
        const bytes = base64ToBytes(res.encryptedDataBase64);
        triggerBrowserDownload(
          bytes,
          res.clientEncrypted ? `${res.fileName}.enc` : res.fileName,
          res.clientEncrypted ? 'application/octet-stream' : res.mimeType
        );
      }

      notify({
        title: 'Download successful',
        message: `"${item.fileName}" downloaded and recorded in activity logs.`,
        type: 'success',
      });
      loadData();
    } catch (err) {
      const message = err.message || 'Download rejected by server security checks.';
      setDownloadError(message);
      notify({
        title: 'Download rejected',
        message,
        type: 'error',
      });
      loadData();
    } finally {
      setDownloadingId(null);
    }
  };

  const handleOpenManualLink = (e) => {
    e.preventDefault();
    const raw = linkInput.trim();
    if (!raw) return;
    let path = raw;
    try {
      const parsed = new URL(raw);
      path = parsed.pathname + parsed.hash;
    } catch {
      if (!raw.startsWith('/share/')) {
        path = `/share/${encodeURIComponent(raw)}`;
      }
    }
    onOpenShare(path);
  };

  const handleRequestAccess = async (e) => {
    e.preventDefault();
    const raw = reqToken.trim();
    if (!raw) return;
    let token = raw;
    const match = raw.match(/\/share\/([^/#?]+)/);
    if (match) token = decodeURIComponent(match[1]);

    setReqSubmitting(true);
    try {
      await api.createShareRequest({ shareToken: token, message: reqMessage.trim() });
      notify({
        title: 'Access request sent',
        message: 'The file owner will see your request in Share Requests.',
        type: 'success',
      });
      setReqToken('');
      setReqMessage('');
      loadData();
    } catch (err) {
      notify({ title: 'Could not send request', message: err.message, type: 'error' });
    } finally {
      setReqSubmitting(false);
    }
  };

  const handleSaveProfile = async (e) => {
    e.preventDefault();
    setProfileErr('');
    setProfileMsg('');
    if (profileForm.fullName.trim().length < 2) {
      setProfileErr('Full name must be at least 2 characters.');
      return;
    }
    if (!USERNAME_REGEX.test(profileForm.username.trim())) {
      setProfileErr('Username must be 3–32 characters (letters, numbers, dots, underscores, hyphens).');
      return;
    }
    setProfileSaving(true);
    try {
      const res = await api.updateProfile({
        fullName: profileForm.fullName.trim(),
        username: profileForm.username.trim().toLowerCase(),
      });
      updateUserSession(res.user, res.token);
      setProfileMsg('Profile updated successfully.');
      notify({ title: 'Profile saved', message: 'Your profile details were updated.', type: 'success' });
    } catch (err) {
      setProfileErr(err.message);
    } finally {
      setProfileSaving(false);
    }
  };

  const handleChangePassword = async (e) => {
    e.preventDefault();
    setPwErr('');
    setPwMsg('');
    if (!pwForm.currentPassword) {
      setPwErr('Please enter your current password.');
      return;
    }
    if (!evaluatePasswordStrength(pwForm.newPassword).isStrongEnough) {
      setPwErr('New password must meet all 5 security requirements.');
      return;
    }
    if (pwForm.newPassword !== pwForm.confirmPassword) {
      setPwErr('Passwords do not match.');
      return;
    }
    setPwSaving(true);
    try {
      const res = await api.changePassword(pwForm);
      setPwMsg(res.message);
      setPwForm({ currentPassword: '', newPassword: '', confirmPassword: '' });
      notify({ title: 'Password changed', message: 'Your new password is stored with bcrypt.', type: 'success' });
      loadData();
    } catch (err) {
      setPwErr(err.message);
    } finally {
      setPwSaving(false);
    }
  };

  const handleSignOut = async () => {
    await logout();
    onGoHome();
  };

  const initials = (user?.fullName || 'RE')
    .split(' ')
    .map((p) => p[0])
    .join('')
    .slice(0, 2)
    .toUpperCase();

  const renderSharedTable = (rows) => (
    <section className="panel">
      <div className="panel-header">
        <div>
          <h2>Shared With Me</h2>
          <p>Showing only files exclusively shared with {user?.email}</p>
        </div>
        <div className="table-toolbar">
          <div className="search-input-wrap">
            <IconSearch size={15} />
            <input
              type="text"
              className="form-input search-input"
              placeholder="Search file or owner..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
            />
          </div>
          <select
            className="form-select toolbar-select"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            aria-label="Filter by access status"
          >
            <option value="">All Statuses</option>
            <option value="active">Active</option>
            <option value="expired">Expired</option>
            <option value="limit_reached">Limit Reached</option>
            <option value="revoked">Revoked</option>
          </select>
        </div>
      </div>

      {downloadError && (
        <div style={{ padding: '14px 24px 0' }}>
          <div className="form-error">{downloadError}</div>
        </div>
      )}

      {loading ? (
        <div className="empty-state">Loading shared files...</div>
      ) : rows.length === 0 ? (
        <div className="empty-state">
          <div className="empty-state-icon">
            <IconLock size={24} />
          </div>
          <h3>{data.sharedWithMe.length === 0 ? 'No files shared with you yet' : 'No matching files'}</h3>
          <p>
            {data.sharedWithMe.length === 0
              ? `Files shared directly with ${user?.email} by an Owner will appear here automatically.`
              : 'Try clearing your search or status filter.'}
          </p>
        </div>
      ) : (
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>File Name</th>
                <th>Owner Name</th>
                <th>File Size</th>
                <th>Shared Date</th>
                <th>Expiry Date</th>
                <th>Remaining Downloads</th>
                <th>Access Status</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((item) => (
                <tr key={item.id}>
                  <td>
                    <div className="file-cell">
                      <div className="file-icon-box">
                        <IconFile size={17} />
                      </div>
                      <div>
                        <div className="file-name">{item.fileName}</div>
                        {item.message && (
                          <div className="file-meta">&ldquo;{item.message}&rdquo;</div>
                        )}
                      </div>
                    </div>
                  </td>
                  <td>{item.ownerName || 'File Owner'}</td>
                  <td style={{ whiteSpace: 'nowrap' }}>{formatBytes(item.fileSize)}</td>
                  <td style={{ whiteSpace: 'nowrap' }}>{formatDateTime(item.createdAt)}</td>
                  <td style={{ whiteSpace: 'nowrap' }} title={formatExpiryRemaining(item.expiresAt)}>
                    {formatDateTime(item.expiresAt)}
                  </td>
                  <td style={{ whiteSpace: 'nowrap' }}>
                    {item.remainingDownloads === null
                      ? 'Unlimited'
                      : `${item.remainingDownloads} of ${item.maxDownloads}`}
                  </td>
                  <td>
                    <span className={`badge badge-${item.status}`}>
                      {statusLabel(item.status)}
                    </span>
                  </td>
                  <td>
                    <button
                      type="button"
                      className={`btn btn-sm ${item.status === 'active' ? 'btn-primary' : 'btn-outline'}`}
                      onClick={() => handleDownload(item)}
                      disabled={downloadingId === item.id}
                      title={
                        item.status === 'active'
                          ? 'Verify permissions and download'
                          : 'Click to verify status'
                      }
                    >
                      <IconDownloadLimit size={14} />
                      {downloadingId === item.id ? 'Checking...' : 'Download'}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );

  return (
    <div className="dash-shell">
      <aside className="dash-sidebar">
        <div className="dash-brand">
          <button
            type="button"
            onClick={onGoHome}
            style={{ background: 'none', border: 'none', padding: 0, cursor: 'pointer' }}
            aria-label="Back to SecureShare home"
          >
            <Logo size={32} />
          </button>
          <span className="role-pill">Recipient Portal</span>
        </div>

        <nav className="dash-nav" aria-label="Recipient dashboard navigation">
          {NAV_ITEMS.map(({ id, label, icon: Icon }) => (
            <button
              key={id}
              type="button"
              className={`dash-nav-btn ${activeTab === id ? 'active' : ''}`}
              onClick={() => setActiveTab(id)}
            >
              <Icon size={19} />
              <span style={{ flex: 1 }}>{label}</span>
              {id === 'notifications' && (data.stats?.unreadNotifications ?? 0) > 0 && (
                <span className="nav-count-badge">{data.stats.unreadNotifications}</span>
              )}
            </button>
          ))}

          <button type="button" className="dash-nav-btn dash-nav-logout" onClick={handleSignOut}>
            <IconLogOut size={19} />
            Logout
          </button>
        </nav>

        <div className="dash-user-card">
          <div className="dash-user-row">
            <div className="dash-avatar">{initials}</div>
            <div className="dash-user-meta">
              <strong>{user?.fullName}</strong>
              <span>@{user?.username}</span>
            </div>
          </div>
          <div className="dash-sidebar-actions">
            <button type="button" className="btn btn-outline-light btn-sm" onClick={onGoHome}>
              Main Site
            </button>
          </div>
        </div>
      </aside>

      <div className="dash-main">
        <div className="dash-mobile-nav">
          {NAV_ITEMS.map(({ id, label }) => (
            <button
              key={id}
              type="button"
              className={activeTab === id ? 'active' : ''}
              onClick={() => setActiveTab(id)}
            >
              {label}
            </button>
          ))}
          <button type="button" onClick={handleSignOut}>
            Logout
          </button>
        </div>

        <header className="dash-topbar">
          <div>
            <h1>
              {activeTab === 'dashboard' && `Welcome, ${user?.fullName || 'Recipient'}`}
              {activeTab === 'shared' && 'Shared With Me'}
              {activeTab === 'downloaded' && 'Downloaded Files'}
              {activeTab === 'notifications' && 'Notifications'}
              {activeTab === 'profile' && 'Profile & Security'}
            </h1>
            <p>
              Authorized recipient inbox for{' '}
              <strong style={{ color: 'var(--navy-900)' }}>{user?.email}</strong>
            </p>
          </div>
          <div className="dash-topbar-actions">
            <button type="button" className="btn btn-outline btn-sm" onClick={loadData}>
              Refresh
            </button>
          </div>
        </header>

        <main className="dash-content">
          {activeTab === 'dashboard' && (
            <>
              <div className="stat-grid">
                <div className="stat-card">
                  <div>
                    <span>Shared With Me</span>
                    <strong>{data.stats?.totalShared ?? 0}</strong>
                  </div>
                  <div className="stat-icon">
                    <IconShare />
                  </div>
                </div>
                <div className="stat-card">
                  <div>
                    <span>Active Links</span>
                    <strong>{data.stats?.activeLinks ?? 0}</strong>
                  </div>
                  <div className="stat-icon">
                    <IconShield />
                  </div>
                </div>
                <div className="stat-card">
                  <div>
                    <span>Downloaded Files</span>
                    <strong>{data.stats?.downloadsCompleted ?? 0}</strong>
                  </div>
                  <div className="stat-icon">
                    <IconDownloadLimit />
                  </div>
                </div>
                <div className="stat-card">
                  <div>
                    <span>Expired / Revoked</span>
                    <strong>{data.stats?.expiredOrRevoked ?? 0}</strong>
                  </div>
                  <div className="stat-icon">
                    <IconRevoke />
                  </div>
                </div>
              </div>

              {renderSharedTable(filteredShares)}

              <div className="settings-grid">
                <section className="panel">
                  <div className="panel-header">
                    <div>
                      <h2>Open a Share Link</h2>
                      <p>Paste a SecureShare link or token sent directly to you</p>
                    </div>
                  </div>
                  <div style={{ padding: '18px 24px' }}>
                    <form className="open-link-bar" onSubmit={handleOpenManualLink}>
                      <input
                        type="text"
                        className="form-input mono"
                        placeholder="http://localhost:5173/share/<token>"
                        value={linkInput}
                        onChange={(e) => setLinkInput(e.target.value)}
                      />
                      <button type="submit" className="btn btn-primary">
                        Open
                        <IconArrowRight size={15} />
                      </button>
                    </form>
                  </div>
                </section>

                <section className="panel">
                  <div className="panel-header">
                    <div>
                      <h2>Request Renewed Access</h2>
                      <p>Ask an Owner to re-share an expired or limited file</p>
                    </div>
                  </div>
                  <div style={{ padding: '18px 24px' }}>
                    <form className="open-link-bar" onSubmit={handleRequestAccess}>
                      <input
                        type="text"
                        className="form-input mono"
                        placeholder="Share token"
                        value={reqToken}
                        onChange={(e) => setReqToken(e.target.value)}
                        required
                      />
                      <input
                        type="text"
                        className="form-input"
                        placeholder="Reason (optional)"
                        value={reqMessage}
                        onChange={(e) => setReqMessage(e.target.value)}
                      />
                      <button type="submit" className="btn btn-navy" disabled={reqSubmitting}>
                        {reqSubmitting ? 'Sending...' : 'Request'}
                      </button>
                    </form>
                  </div>
                </section>
              </div>
            </>
          )}

          {activeTab === 'shared' && renderSharedTable(filteredShares)}

          {activeTab === 'downloaded' && (
            <section className="panel">
              <div className="panel-header">
                <div>
                  <h2>Downloaded Files History</h2>
                  <p>Verified downloads recorded in your security activity logs</p>
                </div>
              </div>
              {data.downloadedFiles.length === 0 ? (
                <div className="empty-state">
                  <div className="empty-state-icon">
                    <IconDownloadLimit size={24} />
                  </div>
                  <h3>No downloads yet</h3>
                  <p>Successfully verified downloads from Shared With Me will appear here.</p>
                </div>
              ) : (
                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>File Name</th>
                        <th>Owner Name</th>
                        <th>File Size</th>
                        <th>Downloaded Date</th>
                        <th>IP Address</th>
                        <th>Status</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.downloadedFiles.map((dl) => (
                        <tr key={dl.id}>
                          <td className="file-name">{dl.fileName}</td>
                          <td>{dl.ownerName || 'File Owner'}</td>
                          <td>{dl.fileSize ? formatBytes(dl.fileSize) : '—'}</td>
                          <td style={{ whiteSpace: 'nowrap' }}>{formatDateTime(dl.downloadedAt)}</td>
                          <td className="mono">{dl.ipAddress || '—'}</td>
                          <td>
                            <span className="badge badge-success">
                              <IconCheck size={12} />
                              Completed
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          )}

          {activeTab === 'notifications' && (
            <section className="panel">
              <div className="panel-header">
                <div>
                  <h2>Notifications</h2>
                  <p>New shares, expiring-soon alerts, revocations, and access request updates</p>
                </div>
              </div>
              {data.notifications.length === 0 ? (
                <div className="empty-state">
                  <div className="empty-state-icon">
                    <IconBell size={24} />
                  </div>
                  <h3>You are all caught up</h3>
                  <p>Notifications about files shared with you will appear here.</p>
                </div>
              ) : (
                <div className="activity-list">
                  {data.notifications.map((n) => (
                    <div key={n.id} className="activity-row">
                      <span
                        className={`activity-dot ${
                          n.type === 'danger'
                            ? 'dot-blocked'
                            : n.type === 'success'
                            ? 'dot-success'
                            : 'dot-info'
                        }`}
                        aria-hidden="true"
                      />
                      <div className="activity-body">
                        <div className="activity-title">
                          <strong>{n.title}</strong>
                          <span className="file-meta">{formatDateTime(n.createdAt)}</span>
                        </div>
                        <p style={{ marginTop: '3px', fontSize: '0.88rem', color: 'var(--text-body)' }}>
                          {n.message}
                        </p>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </section>
          )}

          {activeTab === 'profile' && (
            <div className="settings-grid">
              <section className="panel">
                <div className="panel-header">
                  <div>
                    <h2>Recipient Profile</h2>
                    <p>Manage your display name and username</p>
                  </div>
                </div>
                <form className="settings-form" onSubmit={handleSaveProfile}>
                  <div className="form-group">
                    <label className="form-label" htmlFor="rec-fullname">
                      Full Name
                    </label>
                    <input
                      id="rec-fullname"
                      type="text"
                      className="form-input"
                      value={profileForm.fullName}
                      onChange={(e) => setProfileForm((p) => ({ ...p, fullName: e.target.value }))}
                      required
                    />
                  </div>
                  <div className="form-group">
                    <label className="form-label" htmlFor="rec-username">
                      Username
                    </label>
                    <input
                      id="rec-username"
                      type="text"
                      className="form-input"
                      value={profileForm.username}
                      onChange={(e) => setProfileForm((p) => ({ ...p, username: e.target.value }))}
                      required
                    />
                  </div>
                  <div className="form-group">
                    <label className="form-label">Email Address</label>
                    <input type="email" className="form-input" value={user?.email || ''} disabled />
                    <span className="form-hint">Account role: Recipient (read-only)</span>
                  </div>
                  {profileErr && <div className="form-error">{profileErr}</div>}
                  {profileMsg && <div className="form-success">{profileMsg}</div>}
                  <button type="submit" className="btn btn-primary" disabled={profileSaving}>
                    {profileSaving ? 'Saving...' : 'Save Profile'}
                  </button>
                </form>
              </section>

              <section className="panel">
                <div className="panel-header">
                  <div>
                    <h2>Change Password</h2>
                    <p>Protected with bcrypt hashing (12 salt rounds)</p>
                  </div>
                </div>
                <form className="settings-form" onSubmit={handleChangePassword}>
                  <div className="form-group">
                    <label className="form-label" htmlFor="rec-cur-pw">
                      Current Password
                    </label>
                    <PasswordInput
                      id="rec-cur-pw"
                      name="currentPassword"
                      value={pwForm.currentPassword}
                      onChange={(e) => setPwForm((p) => ({ ...p, currentPassword: e.target.value }))}
                      placeholder="Current password"
                      autoComplete="current-password"
                      required
                    />
                  </div>
                  <div className="form-group">
                    <label className="form-label" htmlFor="rec-new-pw">
                      New Password
                    </label>
                    <PasswordInput
                      id="rec-new-pw"
                      name="newPassword"
                      value={pwForm.newPassword}
                      onChange={(e) => setPwForm((p) => ({ ...p, newPassword: e.target.value }))}
                      placeholder="Strong new password"
                      autoComplete="new-password"
                      required
                    />
                  </div>
                  <PasswordStrengthMeter password={pwForm.newPassword} />
                  <div className="form-group">
                    <label className="form-label" htmlFor="rec-confirm-pw">
                      Confirm New Password
                    </label>
                    <PasswordInput
                      id="rec-confirm-pw"
                      name="confirmPassword"
                      value={pwForm.confirmPassword}
                      onChange={(e) => setPwForm((p) => ({ ...p, confirmPassword: e.target.value }))}
                      placeholder="Confirm new password"
                      autoComplete="new-password"
                      required
                    />
                  </div>
                  {pwErr && <div className="form-error">{pwErr}</div>}
                  {pwMsg && <div className="form-success">{pwMsg}</div>}
                  <button type="submit" className="btn btn-navy" disabled={pwSaving}>
                    {pwSaving ? 'Updating...' : 'Update Password'}
                  </button>
                </form>
              </section>
            </div>
          )}
        </main>
      </div>
    </div>
  );
}
