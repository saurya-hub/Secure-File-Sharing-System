import { useEffect, useState } from 'react';
import Logo from './Logo';
import { IconDownloadLimit, IconFile, IconLock, IconRevoke, IconShield } from './Icons';
import { api } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { base64ToBytes, decryptFileAes256, triggerBrowserDownload } from '../utils/crypto';
import { formatBytes, formatDateTime, statusLabel } from '../utils/format';

export default function ShareLanding({ token, onGoHome, onGoLogin }) {
  const { user, loading: authLoading } = useAuth();
  const [info, setInfo] = useState(null);
  const [loading, setLoading] = useState(true);
  const [errorCode, setErrorCode] = useState('');
  const [error, setError] = useState('');
  const [passcode, setPasscode] = useState('');
  const [manualKey, setManualKey] = useState('');
  const [downloading, setDownloading] = useState(false);
  const [downloadSuccess, setDownloadSuccess] = useState(false);

  const hashMatch = window.location.hash.match(/key=([A-Za-z0-9\-_]+)/);
  const urlKey = hashMatch ? hashMatch[1] : '';

  useEffect(() => {
    if (authLoading) return undefined;
    if (!user) {
      setLoading(false);
      setInfo(null);
      setErrorCode('unauthorized');
      setError('Please sign in with the authorized Recipient account to access this file.');
      return undefined;
    }

    let active = true;
    setLoading(true);
    setError('');
    setErrorCode('');
    api
      .getPublicShare(token)
      .then((res) => {
        if (active) setInfo(res.share);
      })
      .catch((err) => {
        if (active) {
          setInfo(null);
          setErrorCode(err.code || 'error');
          setError(err.message);
        }
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [token, user, authLoading]);

  const handleDownload = async (e) => {
    e.preventDefault();
    setError('');
    setDownloading(true);
    try {
      const res = await api.downloadPublicShare(token, passcode);

      if (res.decrypted && res.dataBase64) {
        const plainBytes = base64ToBytes(res.dataBase64);
        triggerBrowserDownload(plainBytes, res.fileName, res.mimeType);
      } else {
        const keyToUse = urlKey || manualKey.trim();
        if (res.clientEncrypted && res.iv && keyToUse) {
          const plain = await decryptFileAes256(res.encryptedDataBase64, res.iv, keyToUse);
          triggerBrowserDownload(plain, res.fileName, res.mimeType);
        } else {
          const raw = base64ToBytes(res.encryptedDataBase64);
          triggerBrowserDownload(
            raw,
            res.clientEncrypted ? `${res.fileName}.enc` : res.fileName,
            res.clientEncrypted ? 'application/octet-stream' : res.mimeType
          );
        }
      }

      setDownloadSuccess(true);
      const refreshed = await api.getPublicShare(token);
      setInfo(refreshed.share);
    } catch (err) {
      setError(err.message);
    } finally {
      setDownloading(false);
    }
  };

  return (
    <div className="share-page">
      <div style={{ marginBottom: '26px' }}>
        <button
          type="button"
          onClick={onGoHome}
          style={{ background: 'none', border: 'none', padding: 0, cursor: 'pointer' }}
        >
          <Logo />
        </button>
      </div>

      <div className="share-card">
        {loading || authLoading ? (
          <div style={{ textAlign: 'center', padding: '32px 0', color: 'var(--text-muted)' }}>
            Verifying permissions on the backend...
          </div>
        ) : !info ? (
          <div style={{ textAlign: 'center' }}>
            <div
              className="empty-state-icon"
              style={{
                background: errorCode === 'unauthorized' ? 'var(--teal-50)' : 'var(--danger-bg)',
                color: errorCode === 'unauthorized' ? 'var(--teal-700)' : 'var(--danger)',
              }}
            >
              {errorCode === 'unauthorized' ? <IconLock size={24} /> : <IconRevoke size={24} />}
            </div>
            <h3>
              {errorCode === 'unauthorized'
                ? 'Authentication Required'
                : errorCode === 'recipient_mismatch'
                ? 'Access Restricted'
                : 'Link Unavailable'}
            </h3>
            <p style={{ margin: '10px 0 22px', color: 'var(--text-muted)' }}>{error}</p>
            <div style={{ display: 'flex', justifyContent: 'center', gap: '10px', flexWrap: 'wrap' }}>
              {errorCode === 'unauthorized' && (
                <button type="button" className="btn btn-primary" onClick={onGoLogin}>
                  Login as Recipient
                </button>
              )}
              <button type="button" className="btn btn-outline" onClick={onGoHome}>
                Return Home
              </button>
            </div>
          </div>
        ) : (
          <>
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px' }}>
              <span className="eyebrow">
                <IconShield size={14} />
                Recipient Verified
              </span>
              <span className={`badge badge-${info.status}`}>{statusLabel(info.status)}</span>
            </div>

            <div className="share-file-banner">
              <div className="file-icon-box" style={{ width: '48px', height: '48px' }}>
                <IconFile size={22} />
              </div>
              <div style={{ minWidth: 0 }}>
                <div className="file-name" style={{ fontSize: '1.05rem' }}>
                  {info.fileName}
                </div>
                <div className="file-meta">
                  {formatBytes(info.sizeBytes)} • {info.encryptionAlgo}
                  {info.ownerName ? ` • From ${info.ownerName}` : ''}
                </div>
              </div>
            </div>

            {info.message && (
              <div
                style={{
                  marginBottom: '18px',
                  padding: '12px 14px',
                  borderRadius: '10px',
                  background: 'var(--teal-50)',
                  border: '1px solid var(--teal-100)',
                  fontSize: '0.88rem',
                  color: 'var(--navy-800)',
                }}
              >
                <strong style={{ display: 'block', fontSize: '0.76rem', color: 'var(--teal-700)', marginBottom: '2px' }}>
                  Message from Owner
                </strong>
                {info.message}
              </div>
            )}

            <div className="share-meta-grid">
              <div className="share-meta-item">
                <span>Expiry Time</span>
                <strong>{formatDateTime(info.expiresAt)}</strong>
              </div>
              <div className="share-meta-item">
                <span>Downloads (Used / Limit)</span>
                <strong>
                  {info.downloadCount} / {info.maxDownloads}
                </strong>
              </div>
            </div>

            {info.status !== 'active' ? (
              <div className="form-error">
                {info.status === 'revoked' && 'Access to this file has been revoked by the owner.'}
                {info.status === 'expired' && 'This share link has expired and is no longer accessible.'}
                {info.status === 'limit_reached' &&
                  'This share link has reached its maximum download limit.'}
              </div>
            ) : info.canDownload === false ? (
              <div className="form-success">
                You are previewing as the Owner. Only <strong>{info.recipientEmail}</strong> can
                download this file using this token.
              </div>
            ) : (
              <form onSubmit={handleDownload} className="contact-form">
                {info.hasPasscode && (
                  <div className="form-group">
                    <label className="form-label" htmlFor="share-passcode-input">
                      Enter Link Passcode
                    </label>
                    <input
                      id="share-passcode-input"
                      type="password"
                      className="form-input"
                      placeholder="Required to unlock download"
                      value={passcode}
                      onChange={(e) => setPasscode(e.target.value)}
                      required
                    />
                  </div>
                )}

                {info.clientEncrypted && !urlKey && (
                  <div className="form-group">
                    <label className="form-label" htmlFor="share-key-input">
                      Decryption Key (Optional)
                    </label>
                    <input
                      id="share-key-input"
                      type="text"
                      className="form-input mono"
                      placeholder="Paste key if provided separately"
                      value={manualKey}
                      onChange={(e) => setManualKey(e.target.value)}
                    />
                  </div>
                )}

                {error && <div className="form-error">{error}</div>}
                {downloadSuccess && (
                  <div className="form-success">
                    File downloaded and verified! Access has been logged.
                  </div>
                )}

                <button type="submit" className="btn btn-primary btn-lg" disabled={downloading}>
                  {downloading ? (
                    <>
                      <span className="spinner" aria-hidden="true" />
                      Downloading...
                    </>
                  ) : (
                    <>
                      <IconDownloadLimit size={18} />
                      Download Secure File
                    </>
                  )}
                </button>
              </form>
            )}
          </>
        )}
      </div>
    </div>
  );
}
