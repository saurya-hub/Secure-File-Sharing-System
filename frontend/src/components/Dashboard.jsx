import { useCallback, useEffect, useMemo, useState } from 'react';
import Logo from './Logo';
import UploadModal from './UploadModal';
import MultiFileUploader from './MultiFileUploader';
import ShareModal from './ShareModal';
import FileDetailsModal from './FileDetailsModal';
import PasswordInput from './PasswordInput';
import PasswordStrengthMeter from './PasswordStrengthMeter';
import {
  IconActivity,
  IconCheck,
  IconCopy,
  IconDashboard,
  IconDownloadLimit,
  IconEye,
  IconFile,
  IconInbox,
  IconLock,
  IconLogOut,
  IconRevoke,
  IconSearch,
  IconSettings,
  IconShare,
  IconShield,
  IconTrash,
  IconUpload,
} from './Icons';
import { api } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import {
  base64ToBytes,
  decryptFileAes256,
  deleteVaultKey,
  getVaultKey,
  triggerBrowserDownload,
} from '../utils/crypto';
import {
  copyToClipboard,
  formatBytes,
  formatDateTime,
  formatExpiryRemaining,
  formatFileType,
  statusLabel,
} from '../utils/format';
import { USERNAME_REGEX, evaluatePasswordStrength } from '../utils/password';

const NAV_ITEMS = [
  { id: 'dashboard', label: 'Dashboard', icon: IconDashboard },
  { id: 'files', label: 'My Files', icon: IconFile },
  { id: 'upload', label: 'Upload Files', icon: IconUpload },
  { id: 'shared', label: 'Shared Files', icon: IconShare },
  { id: 'requests', label: 'Share Requests', icon: IconInbox },
  { id: 'logs', label: 'Activity Logs', icon: IconActivity },
  { id: 'settings', label: 'Settings', icon: IconSettings },
];

export default function Dashboard({ onGoHome }) {
  const { user, logout, updateUserSession } = useAuth();
  const { notify } = useToast();

  const [activeTab, setActiveTab] = useState('dashboard');
  const [stats, setStats] = useState(null);
  const [files, setFiles] = useState([]);
  const [shares, setShares] = useState([]);
  const [requests, setRequests] = useState([]);
  const [logs, setLogs] = useState([]);
  const [loading, setLoading] = useState(true);

  // Filters & search
  const [fileSearch, setFileSearch] = useState('');
  const [fileStatusFilter, setFileStatusFilter] = useState('');
  const [requestFilter, setRequestFilter] = useState('');
  const [logSearch, setLogSearch] = useState('');
  const [logActivityFilter, setLogActivityFilter] = useState('');
  const [logFilter, setLogFilter] = useState('');

  // Modals
  const [uploadModalOpen, setUploadModalOpen] = useState(false);
  const [shareTarget, setShareTarget] = useState(null);
  const [detailsTarget, setDetailsTarget] = useState(null);

  // Settings tab state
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

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const logParams = { limit: 200 };
      if (logFilter) logParams.status = logFilter;
      if (logActivityFilter) logParams.activityType = logActivityFilter;
      if (logSearch.trim()) logParams.q = logSearch.trim();

      const [statsRes, filesRes, sharesRes, reqRes, logsRes] = await Promise.all([
        api.dashboardStats(),
        api.listFiles(),
        api.listShares(),
        api.listShareRequests(requestFilter ? { status: requestFilter } : {}),
        api.listLogs(logParams),
      ]);
      setStats(statsRes);
      setFiles(filesRes.files);
      setShares(sharesRes.shares);
      setRequests(reqRes.requests);
      setLogs(logsRes.logs);
    } catch (err) {
      notify({ title: 'Could not load dashboard', message: err.message, type: 'error' });
    } finally {
      setLoading(false);
    }
  }, [logFilter, logActivityFilter, logSearch, requestFilter, notify]);

  useEffect(() => {
    loadAll();
  }, [loadAll]);

  const pendingRequestCount = stats?.pendingRequests ?? requests.filter((r) => r.status === 'pending').length;

  const filteredFiles = useMemo(() => {
    const q = fileSearch.trim().toLowerCase();
    return files.filter((f) => {
      if (fileStatusFilter && f.sharedStatus !== fileStatusFilter) return false;
      if (!q) return true;
      return (
        f.name.toLowerCase().includes(q) ||
        formatFileType(f.mimeType, f.name).toLowerCase().includes(q)
      );
    });
  }, [files, fileSearch, fileStatusFilter]);

  const handleDownloadOwner = async (file) => {
    try {
      const res = await api.downloadFile(file.id);
      if (res.decrypted && res.dataBase64) {
        const plainBytes = base64ToBytes(res.dataBase64);
        triggerBrowserDownload(plainBytes, res.file.name, res.file.mimeType);
        notify({ title: 'Decrypted & downloaded', message: `${file.name} verified with AES-256-GCM.`, type: 'success' });
      } else {
        const localKey = getVaultKey(file.id);
        if (localKey && res.file.iv) {
          const plain = await decryptFileAes256(res.encryptedDataBase64, res.file.iv, localKey);
          triggerBrowserDownload(plain, res.file.name, res.file.mimeType);
          notify({ title: 'Decrypted & downloaded', message: `${file.name} saved.`, type: 'success' });
        } else {
          const cipherBytes = base64ToBytes(res.encryptedDataBase64);
          triggerBrowserDownload(cipherBytes, `${file.name}.enc`, 'application/octet-stream');
          notify({
            title: 'Downloaded encrypted blob',
            message: 'Vault key not stored in this browser; saved ciphertext copy.',
            type: 'success',
          });
        }
      }
      loadAll();
    } catch (err) {
      notify({ title: 'Download failed', message: err.message, type: 'error' });
    }
  };

  const handleDeleteFile = async (file) => {
    if (!window.confirm(`Permanently delete "${file.name}" and revoke all associated share links?`)) {
      return;
    }
    try {
      await api.deleteFile(file.id);
      deleteVaultKey(file.id);
      if (detailsTarget?.id === file.id) setDetailsTarget(null);
      notify({ title: 'File deleted', message: `${file.name} removed permanently.`, type: 'success' });
      loadAll();
    } catch (err) {
      notify({ title: 'Delete failed', message: err.message, type: 'error' });
    }
  };

  const handleRevokeAllForFile = async (file) => {
    try {
      const res = await api.revokeAllFileShares(file.id);
      notify({
        title: 'Access revoked',
        message:
          res.revokedCount > 0
            ? `Revoked ${res.revokedCount} active link(s) for ${file.name}.`
            : `No active links remained for ${file.name}.`,
        type: 'success',
      });
      loadAll();
    } catch (err) {
      notify({ title: 'Revoke failed', message: err.message, type: 'error' });
    }
  };

  const handleRevokeShare = async (share) => {
    try {
      await api.revokeShare(share.id);
      notify({
        title: 'Share link revoked',
        message: `Access revoked for ${share.fileName}.`,
        type: 'success',
      });
      loadAll();
    } catch (err) {
      notify({ title: 'Revoke failed', message: err.message, type: 'error' });
    }
  };

  const handleCopyShareLink = async (share) => {
    const key = getVaultKey(share.fileId);
    const url = `${window.location.origin}/share/${share.token}${key ? `#key=${key}` : ''}`;
    await copyToClipboard(url);
    notify({ title: 'Link copied', message: 'Share URL copied to clipboard.', type: 'success' });
  };

  const handleApproveRequest = async (reqItem) => {
    try {
      await api.approveShareRequest(reqItem.id, { expiresInHours: 24, maxDownloads: 3 });
      notify({
        title: 'Request approved',
        message: `Shared "${reqItem.fileName}" with ${reqItem.requesterEmail} (24h, 3 downloads).`,
        type: 'success',
      });
      loadAll();
    } catch (err) {
      notify({ title: 'Approval failed', message: err.message, type: 'error' });
    }
  };

  const handleDenyRequest = async (reqItem) => {
    try {
      await api.denyShareRequest(reqItem.id);
      notify({
        title: 'Request denied',
        message: `Declined access request from ${reqItem.requesterEmail}.`,
        type: 'success',
      });
      loadAll();
    } catch (err) {
      notify({ title: 'Action failed', message: err.message, type: 'error' });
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
      setProfileMsg('Profile updated and JWT session refreshed.');
      notify({ title: 'Profile saved', message: 'Your account details were updated.', type: 'success' });
      loadAll();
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
      setPwErr('New password must satisfy all 5 security requirements.');
      return;
    }
    if (pwForm.newPassword !== pwForm.confirmPassword) {
      setPwErr('New password and confirmation do not match.');
      return;
    }
    setPwSaving(true);
    try {
      const res = await api.changePassword(pwForm);
      setPwMsg(res.message);
      setPwForm({ currentPassword: '', newPassword: '', confirmPassword: '' });
      notify({ title: 'Password updated', message: 'Re-hashed securely with bcrypt.', type: 'success' });
      loadAll();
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

  const initials = (user?.fullName || 'OW')
    .split(' ')
    .map((p) => p[0])
    .join('')
    .slice(0, 2)
    .toUpperCase();

  const renderFileTable = (rows, showToolbar = true) => (
    <section className="panel">
      <div className="panel-header">
        <div>
          <h2>File Management</h2>
          <p>Encrypt, share, inspect, download, revoke access, or delete your vault files</p>
        </div>
        {showToolbar && (
          <div className="table-toolbar">
            <div className="search-input-wrap">
              <IconSearch size={15} />
              <input
                type="text"
                className="form-input search-input"
                placeholder="Search file name or type..."
                value={fileSearch}
                onChange={(e) => setFileSearch(e.target.value)}
              />
            </div>
            <select
              className="form-select toolbar-select"
              value={fileStatusFilter}
              onChange={(e) => setFileStatusFilter(e.target.value)}
              aria-label="Filter by shared status"
            >
              <option value="">All Statuses</option>
              <option value="shared">Shared</option>
              <option value="private">Private</option>
              <option value="revoked">Revoked</option>
            </select>
          </div>
        )}
      </div>

      {rows.length === 0 ? (
        <div className="empty-state">
          <div className="empty-state-icon">
            <IconLock size={24} />
          </div>
          <h3>{files.length === 0 ? 'No files uploaded yet' : 'No matching files'}</h3>
          <p>
            {files.length === 0
              ? 'Upload your first document to encrypt it with AES-256-GCM and start sharing securely.'
              : 'Try adjusting your search query or status filter.'}
          </p>
          {files.length === 0 && (
            <button type="button" className="btn btn-primary" onClick={() => setActiveTab('upload')}>
              <IconUpload size={16} />
              Upload First File
            </button>
          )}
        </div>
      ) : (
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>File Name</th>
                <th>File Type</th>
                <th>File Size</th>
                <th>Upload Date</th>
                <th>Shared Status</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((file) => (
                <tr key={file.id}>
                  <td>
                    <div className="file-cell">
                      <div className="file-icon-box">
                        <IconFile size={17} />
                      </div>
                      <div>
                        <div className="file-name">{file.name}</div>
                        <div className="file-meta mono">AES-256-GCM</div>
                      </div>
                    </div>
                  </td>
                  <td>{formatFileType(file.mimeType, file.name)}</td>
                  <td style={{ whiteSpace: 'nowrap' }}>{formatBytes(file.sizeBytes)}</td>
                  <td style={{ whiteSpace: 'nowrap' }}>{formatDateTime(file.createdAt)}</td>
                  <td>
                    <span
                      className={`badge badge-${
                        file.sharedStatus === 'shared'
                          ? 'active'
                          : file.sharedStatus === 'revoked'
                          ? 'revoked'
                          : 'info'
                      }`}
                    >
                      {statusLabel(file.sharedStatus)}
                      {file.activeShares > 0 ? ` (${file.activeShares})` : ''}
                    </span>
                  </td>
                  <td>
                    <div className="row-actions">
                      <button
                        type="button"
                        className="btn btn-primary btn-sm"
                        onClick={() => setShareTarget(file)}
                        title="Share file"
                      >
                        <IconShare size={13} />
                        Share
                      </button>
                      <button
                        type="button"
                        className="btn btn-outline btn-sm"
                        onClick={() => handleDownloadOwner(file)}
                        title="Decrypt & Download"
                      >
                        <IconDownloadLimit size={13} />
                        Download
                      </button>
                      <button
                        type="button"
                        className="btn btn-outline btn-sm"
                        onClick={() => setDetailsTarget(file)}
                        title="View Details"
                      >
                        <IconEye size={13} />
                        View Details
                      </button>
                      <button
                        type="button"
                        className="btn btn-outline btn-sm"
                        onClick={() => handleRevokeAllForFile(file)}
                        disabled={file.activeShares === 0}
                        title={
                          file.activeShares > 0
                            ? 'Revoke all active share links'
                            : 'No active links to revoke'
                        }
                      >
                        <IconRevoke size={13} />
                        Revoke Access
                      </button>
                      <button
                        type="button"
                        className="btn btn-danger btn-sm"
                        onClick={() => handleDeleteFile(file)}
                        title="Delete file permanently"
                      >
                        <IconTrash size={13} />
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
          <span className="role-pill">Owner Portal</span>
        </div>

        <nav className="dash-nav" aria-label="Owner dashboard navigation">
          {NAV_ITEMS.map(({ id, label, icon: Icon }) => (
            <button
              key={id}
              type="button"
              className={`dash-nav-btn ${activeTab === id ? 'active' : ''}`}
              onClick={() => setActiveTab(id)}
            >
              <Icon size={19} />
              <span style={{ flex: 1 }}>{label}</span>
              {id === 'requests' && pendingRequestCount > 0 && (
                <span className="nav-count-badge">{pendingRequestCount}</span>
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
              {id === 'requests' && pendingRequestCount > 0 ? ` (${pendingRequestCount})` : ''}
            </button>
          ))}
          <button type="button" onClick={handleSignOut}>
            Logout
          </button>
        </div>

        <header className="dash-topbar">
          <div>
            <h1>
              {activeTab === 'dashboard' && `Welcome back, ${user?.fullName || 'Owner'}`}
              {activeTab === 'files' && 'My Files'}
              {activeTab === 'upload' && 'Upload Files'}
              {activeTab === 'shared' && 'Shared Files'}
              {activeTab === 'requests' && 'Share Requests'}
              {activeTab === 'logs' && 'Activity Logs'}
              {activeTab === 'settings' && 'Settings'}
            </h1>
            <p>
              {activeTab === 'dashboard' &&
                'Monitor your encrypted vault, active share links, and recent security activity.'}
              {activeTab === 'files' && 'Search, inspect, download, revoke, or delete encrypted files.'}
              {activeTab === 'upload' && 'Client-side AES-256-GCM encryption before upload.'}
              {activeTab === 'shared' && 'Manage all share links, limits, expirations, and revocations.'}
              {activeTab === 'requests' && 'Approve or deny recipient access requests in one click.'}
              {activeTab === 'logs' && 'Complete audit trail of uploads, downloads, and blocked attempts.'}
              {activeTab === 'settings' && 'Manage your Owner profile and bcrypt password security.'}
            </p>
          </div>
          <div className="dash-topbar-actions">
            <button type="button" className="btn btn-outline btn-sm" onClick={loadAll}>
              Refresh
            </button>
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => setUploadModalOpen(true)}
            >
              <IconUpload size={16} />
              Upload Files
            </button>
          </div>
        </header>

        <main className="dash-content">
          {loading && !stats ? (
            <div className="panel" style={{ padding: '56px', textAlign: 'center', color: 'var(--text-muted)' }}>
              Loading Owner Dashboard...
            </div>
          ) : (
            <>
              {/* Top 4 KPI Stat Cards on Dashboard */}
              {activeTab === 'dashboard' && (
                <>
                  <div className="stat-grid">
                    <div className="stat-card">
                      <div>
                        <span>Total Uploaded Files</span>
                        <strong>{stats?.totalFiles ?? 0}</strong>
                      </div>
                      <div className="stat-icon">
                        <IconFile />
                      </div>
                    </div>
                    <div className="stat-card">
                      <div>
                        <span>Total Shared Files</span>
                        <strong>{stats?.totalSharedFiles ?? 0}</strong>
                      </div>
                      <div className="stat-icon">
                        <IconShare />
                      </div>
                    </div>
                    <div className="stat-card">
                      <div>
                        <span>Active Share Links</span>
                        <strong>{stats?.activeShares ?? 0}</strong>
                      </div>
                      <div className="stat-icon">
                        <IconShield />
                      </div>
                    </div>
                    <div className="stat-card">
                      <div>
                        <span>Total Storage Used</span>
                        <strong>{formatBytes(stats?.storageBytes ?? 0)}</strong>
                      </div>
                      <div className="stat-icon">
                        <IconLock />
                      </div>
                    </div>
                  </div>

                  {renderFileTable(filteredFiles, true)}

                  {/* Recent Activity Section */}
                  <section className="panel">
                    <div className="panel-header">
                      <div>
                        <h2>Recent Activity</h2>
                        <p>Latest security events across your encrypted vault</p>
                      </div>
                      <button
                        type="button"
                        className="btn btn-outline btn-sm"
                        onClick={() => setActiveTab('logs')}
                      >
                        View All Logs
                      </button>
                    </div>
                    {logs.length === 0 ? (
                      <div className="empty-state">
                        <h3>No recent activity yet</h3>
                      </div>
                    ) : (
                      <div className="activity-list">
                        {logs.slice(0, 6).map((log) => (
                          <div key={log.id} className="activity-row">
                            <span className={`activity-dot dot-${log.status}`} aria-hidden="true" />
                            <div className="activity-body">
                              <div className="activity-title">
                                <strong>{log.detail}</strong>
                                <span className={`badge badge-${log.status}`}>
                                  {statusLabel(log.status)}
                                </span>
                              </div>
                              <div className="activity-meta">
                                <span className="mono">{log.action}</span>
                                <span>•</span>
                                <span>{log.actorLabel || 'System'}</span>
                                <span>•</span>
                                <span>{formatDateTime(log.createdAt)}</span>
                              </div>
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                  </section>
                </>
              )}

              {/* My Files View */}
              {activeTab === 'files' && renderFileTable(filteredFiles, true)}

              {/* Dedicated Multi-File Upload View */}
              {activeTab === 'upload' && (
                <section className="panel">
                  <div className="panel-header">
                    <div>
                      <h2>Upload &amp; Encrypt Multiple Files</h2>
                      <p>
                        Validated by Multer middleware, encrypted with AES-256-GCM on the server,
                        and stored with metadata in MongoDB
                      </p>
                    </div>
                  </div>
                  <div style={{ padding: '26px 24px' }}>
                    <MultiFileUploader onUploaded={() => loadAll()} />
                  </div>
                </section>
              )}

              {/* Shared Files View */}
              {activeTab === 'shared' && (
                <section className="panel">
                  <div className="panel-header">
                    <div>
                      <h2>Shared Files &amp; Active Links</h2>
                      <p>Control expiring links, download limits, passcodes, and instant revocation</p>
                    </div>
                  </div>
                  {shares.length === 0 ? (
                    <div className="empty-state">
                      <div className="empty-state-icon">
                        <IconShare size={24} />
                      </div>
                      <h3>No shared links yet</h3>
                      <p>Open My Files and click Share to generate a protected download link.</p>
                    </div>
                  ) : (
                    <div className="table-wrap">
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th>File / Recipient</th>
                            <th>Status</th>
                            <th>Downloads</th>
                            <th>Expiration</th>
                            <th>Protection</th>
                            <th>Actions</th>
                          </tr>
                        </thead>
                        <tbody>
                          {shares.map((share) => (
                            <tr key={share.id}>
                              <td>
                                <div className="file-name">{share.fileName}</div>
                                <div className="file-meta">
                                  {share.recipientEmail || share.label || 'Link share'}
                                </div>
                              </td>
                              <td>
                                <span className={`badge badge-${share.status}`}>
                                  {statusLabel(share.status)}
                                </span>
                              </td>
                              <td>
                                {share.downloadCount} / {share.maxDownloads ?? '∞'}
                              </td>
                              <td title={formatDateTime(share.expiresAt)}>
                                {formatExpiryRemaining(share.expiresAt)}
                              </td>
                              <td>
                                <span className="badge badge-info">
                                  {share.hasPasscode ? 'Passcode' : 'AES Key Fragment'}
                                </span>
                              </td>
                              <td>
                                <div className="row-actions">
                                  {share.status === 'active' && (
                                    <>
                                      <button
                                        type="button"
                                        className="btn btn-outline btn-sm"
                                        onClick={() => handleCopyShareLink(share)}
                                      >
                                        <IconCopy size={13} />
                                        Copy Link
                                      </button>
                                      <button
                                        type="button"
                                        className="btn btn-danger btn-sm"
                                        onClick={() => handleRevokeShare(share)}
                                      >
                                        <IconRevoke size={13} />
                                        Revoke
                                      </button>
                                    </>
                                  )}
                                </div>
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </section>
              )}

              {/* Share Requests View */}
              {activeTab === 'requests' && (
                <section className="panel">
                  <div className="panel-header">
                    <div>
                      <h2>Incoming Share Requests</h2>
                      <p>Review recipient requests and approve or deny access with one click</p>
                    </div>
                    <select
                      className="form-select toolbar-select"
                      value={requestFilter}
                      onChange={(e) => setRequestFilter(e.target.value)}
                      aria-label="Filter share requests"
                    >
                      <option value="">All Requests</option>
                      <option value="pending">Pending</option>
                      <option value="approved">Approved</option>
                      <option value="denied">Denied</option>
                    </select>
                  </div>
                  {requests.length === 0 ? (
                    <div className="empty-state">
                      <div className="empty-state-icon">
                        <IconInbox size={24} />
                      </div>
                      <h3>No share requests</h3>
                      <p>
                        When a Recipient requests access to one of your files, you can approve or
                        deny it right here.
                      </p>
                    </div>
                  ) : (
                    <div className="table-wrap">
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th>Requester</th>
                            <th>Requested File</th>
                            <th>Message</th>
                            <th>Status</th>
                            <th>Date</th>
                            <th>Actions</th>
                          </tr>
                        </thead>
                        <tbody>
                          {requests.map((item) => (
                            <tr key={item.id}>
                              <td>
                                <div className="file-name">{item.requesterName}</div>
                                <div className="file-meta">{item.requesterEmail}</div>
                              </td>
                              <td className="file-name">{item.fileName}</td>
                              <td style={{ maxWidth: '260px' }}>{item.message}</td>
                              <td>
                                <span
                                  className={`badge badge-${
                                    item.status === 'approved'
                                      ? 'active'
                                      : item.status === 'denied'
                                      ? 'revoked'
                                      : 'warning'
                                  }`}
                                >
                                  {statusLabel(item.status)}
                                </span>
                              </td>
                              <td style={{ whiteSpace: 'nowrap' }}>{formatDateTime(item.createdAt)}</td>
                              <td>
                                {item.status === 'pending' ? (
                                  <div className="row-actions">
                                    <button
                                      type="button"
                                      className="btn btn-primary btn-sm"
                                      onClick={() => handleApproveRequest(item)}
                                    >
                                      <IconCheck size={13} />
                                      Approve
                                    </button>
                                    <button
                                      type="button"
                                      className="btn btn-danger btn-sm"
                                      onClick={() => handleDenyRequest(item)}
                                    >
                                      <IconRevoke size={13} />
                                      Deny
                                    </button>
                                  </div>
                                ) : (
                                  <span style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
                                    {item.responseNote || 'Resolved'}
                                  </span>
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </section>
              )}

              {/* Activity Logs View */}
              {activeTab === 'logs' && (
                <section className="panel">
                  <div className="panel-header">
                    <div>
                      <h2>Security Activity Logs</h2>
                      <p>Owner-only audit trail for your account and encrypted files</p>
                    </div>
                    <div className="table-toolbar">
                      <div className="search-input-wrap">
                        <IconSearch size={15} />
                        <input
                          type="text"
                          className="form-input search-input"
                          placeholder="Search user, file, or activity..."
                          value={logSearch}
                          onChange={(e) => setLogSearch(e.target.value)}
                          aria-label="Search activity logs"
                        />
                      </div>
                      <select
                        className="form-select toolbar-select"
                        value={logActivityFilter}
                        onChange={(e) => setLogActivityFilter(e.target.value)}
                        aria-label="Filter by activity type"
                      >
                        <option value="">All Activity Types</option>
                        <option value="User Login">User Login</option>
                        <option value="User Logout">User Logout</option>
                        <option value="File Upload">File Upload</option>
                        <option value="File Share">File Share</option>
                        <option value="File Download">File Download</option>
                        <option value="Access Revoked">Access Revoked</option>
                        <option value="Failed Access Attempt">Failed Access Attempt</option>
                        <option value="File Deleted">File Deleted</option>
                      </select>
                      <select
                        className="form-select toolbar-select"
                        value={logFilter}
                        onChange={(e) => setLogFilter(e.target.value)}
                        aria-label="Filter activity logs by status"
                      >
                        <option value="">All Statuses</option>
                        <option value="success">Allowed / Success</option>
                        <option value="blocked">Blocked / Failed</option>
                        <option value="info">Info</option>
                      </select>
                    </div>
                  </div>
                  {logs.length === 0 ? (
                    <div className="empty-state">
                      <h3>No matching activity logs found</h3>
                      <p>Try adjusting your search query, activity type, or status filter.</p>
                    </div>
                  ) : (
                    <div className="table-wrap">
                      <table className="data-table">
                        <thead>
                          <tr>
                            <th>User</th>
                            <th>Activity Type</th>
                            <th>File Name</th>
                            <th>Date and Time</th>
                            <th>Status</th>
                          </tr>
                        </thead>
                        <tbody>
                          {logs.map((log) => (
                            <tr key={log.id}>
                              <td>
                                <div className="file-name" style={{ fontSize: '0.88rem' }}>
                                  {log.actorLabel || 'System'}
                                </div>
                                <div className="file-meta mono">{log.ipAddress || '—'}</div>
                              </td>
                              <td>
                                <span className="file-name" style={{ fontSize: '0.88rem' }}>
                                  {log.activityType || log.action}
                                </span>
                                <div className="file-meta">{log.detail}</div>
                              </td>
                              <td>
                                {log.fileName ? (
                                  <span className="file-name">{log.fileName}</span>
                                ) : (
                                  <span className="file-meta">—</span>
                                )}
                              </td>
                              <td style={{ whiteSpace: 'nowrap' }}>{formatDateTime(log.createdAt)}</td>
                              <td>
                                <span className={`badge badge-${log.status}`}>
                                  {statusLabel(log.status)}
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

              {/* Settings View */}
              {activeTab === 'settings' && (
                <div className="settings-grid">
                  <section className="panel">
                    <div className="panel-header">
                      <div>
                        <h2>Profile Settings</h2>
                        <p>Update your display name and username stored in MongoDB</p>
                      </div>
                    </div>
                    <form className="settings-form" onSubmit={handleSaveProfile}>
                      <div className="form-group">
                        <label className="form-label" htmlFor="set-fullname">
                          Full Name
                        </label>
                        <input
                          id="set-fullname"
                          type="text"
                          className="form-input"
                          value={profileForm.fullName}
                          onChange={(e) =>
                            setProfileForm((p) => ({ ...p, fullName: e.target.value }))
                          }
                          required
                        />
                      </div>
                      <div className="form-group">
                        <label className="form-label" htmlFor="set-username">
                          Username
                        </label>
                        <input
                          id="set-username"
                          type="text"
                          className="form-input"
                          value={profileForm.username}
                          onChange={(e) =>
                            setProfileForm((p) => ({ ...p, username: e.target.value }))
                          }
                          required
                        />
                      </div>
                      <div className="form-group">
                        <label className="form-label">Email Address</label>
                        <input type="email" className="form-input" value={user?.email || ''} disabled />
                        <span className="form-hint">Account role: Owner (read-only)</span>
                      </div>
                      {profileErr && <div className="form-error">{profileErr}</div>}
                      {profileMsg && <div className="form-success">{profileMsg}</div>}
                      <button type="submit" className="btn btn-primary" disabled={profileSaving}>
                        {profileSaving ? 'Saving Profile...' : 'Save Profile Changes'}
                      </button>
                    </form>
                  </section>

                  <section className="panel">
                    <div className="panel-header">
                      <div>
                        <h2>Security &amp; Password</h2>
                        <p>Re-hash your account password with bcrypt (12 salt rounds)</p>
                      </div>
                    </div>
                    <form className="settings-form" onSubmit={handleChangePassword}>
                      <div className="form-group">
                        <label className="form-label" htmlFor="set-cur-pw">
                          Current Password
                        </label>
                        <PasswordInput
                          id="set-cur-pw"
                          name="currentPassword"
                          value={pwForm.currentPassword}
                          onChange={(e) =>
                            setPwForm((p) => ({ ...p, currentPassword: e.target.value }))
                          }
                          placeholder="Enter current password"
                          autoComplete="current-password"
                          required
                        />
                      </div>
                      <div className="form-group">
                        <label className="form-label" htmlFor="set-new-pw">
                          New Password
                        </label>
                        <PasswordInput
                          id="set-new-pw"
                          name="newPassword"
                          value={pwForm.newPassword}
                          onChange={(e) =>
                            setPwForm((p) => ({ ...p, newPassword: e.target.value }))
                          }
                          placeholder="Create strong new password"
                          autoComplete="new-password"
                          required
                        />
                      </div>
                      <PasswordStrengthMeter password={pwForm.newPassword} />
                      <div className="form-group">
                        <label className="form-label" htmlFor="set-confirm-pw">
                          Confirm New Password
                        </label>
                        <PasswordInput
                          id="set-confirm-pw"
                          name="confirmPassword"
                          value={pwForm.confirmPassword}
                          onChange={(e) =>
                            setPwForm((p) => ({ ...p, confirmPassword: e.target.value }))
                          }
                          placeholder="Re-enter new password"
                          autoComplete="new-password"
                          required
                        />
                      </div>
                      {pwErr && <div className="form-error">{pwErr}</div>}
                      {pwMsg && <div className="form-success">{pwMsg}</div>}
                      <button type="submit" className="btn btn-navy" disabled={pwSaving}>
                        {pwSaving ? 'Updating Password...' : 'Update Password'}
                      </button>
                    </form>
                  </section>
                </div>
              )}
            </>
          )}
        </main>
      </div>

      <UploadModal
        open={uploadModalOpen}
        onClose={() => setUploadModalOpen(false)}
        onUploaded={() => loadAll()}
      />

      <ShareModal
        file={shareTarget}
        files={files}
        onClose={() => setShareTarget(null)}
        onCreated={() => loadAll()}
      />

      <FileDetailsModal
        file={detailsTarget}
        fileShares={detailsTarget ? shares.filter((s) => s.fileId === detailsTarget.id) : []}
        onClose={() => setDetailsTarget(null)}
        onShare={(f) => {
          setDetailsTarget(null);
          setShareTarget(f);
        }}
        onDownload={(f) => handleDownloadOwner(f)}
        onRevokeAll={(f) => handleRevokeAllForFile(f)}
        onDelete={(f) => handleDeleteFile(f)}
      />
    </div>
  );
}
