import { useEffect } from 'react';
import {
  IconClose,
  IconDownloadLimit,
  IconFile,
  IconRevoke,
  IconShare,
  IconTrash,
} from './Icons';
import { formatBytes, formatDateTime, formatFileType, statusLabel } from '../utils/format';

export default function FileDetailsModal({
  file,
  fileShares = [],
  onClose,
  onShare,
  onDownload,
  onRevokeAll,
  onDelete,
}) {
  useEffect(() => {
    if (!file) return undefined;
    const onKey = (e) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [file, onClose]);

  if (!file) return null;

  const activeCount = fileShares.filter((s) => s.status === 'active').length;

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="file-details-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="modal-card modal-card-lg">
        <div className="modal-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: '12px', minWidth: 0 }}>
            <div className="file-icon-box" style={{ width: '44px', height: '44px' }}>
              <IconFile size={20} />
            </div>
            <div style={{ minWidth: 0 }}>
              <h3 id="file-details-title" style={{ wordBreak: 'break-word' }}>
                {file.name}
              </h3>
              <p>{formatFileType(file.mimeType, file.name)}</p>
            </div>
          </div>
          <button type="button" className="modal-close" onClick={onClose} aria-label="Close modal">
            <IconClose />
          </button>
        </div>

        <div className="modal-body" style={{ display: 'flex', flexDirection: 'column', gap: '18px' }}>
          <div className="details-grid">
            <div className="details-item">
              <span>Original Size</span>
              <strong>{formatBytes(file.sizeBytes)}</strong>
            </div>
            <div className="details-item">
              <span>Encrypted Blob Size</span>
              <strong>{formatBytes(file.encryptedSize)}</strong>
            </div>
            <div className="details-item">
              <span>Upload Date</span>
              <strong>{formatDateTime(file.createdAt)}</strong>
            </div>
            <div className="details-item">
              <span>Shared Status</span>
              <strong>
                <span className={`badge badge-${file.sharedStatus === 'shared' ? 'active' : file.sharedStatus === 'revoked' ? 'revoked' : 'info'}`}>
                  {statusLabel(file.sharedStatus)}
                  {file.activeShares > 0 ? ` (${file.activeShares})` : ''}
                </span>
              </strong>
            </div>
            <div className="details-item">
              <span>Encryption Algorithm</span>
              <strong className="mono">{file.encryptionAlgo || 'AES-256-GCM'}</strong>
            </div>
            <div className="details-item">
              <span>Total Downloads</span>
              <strong>{file.totalDownloads ?? 0}</strong>
            </div>
          </div>

          <div className="details-crypto-box">
            <div>
              <span>SHA-256 Integrity Checksum</span>
              <code className="mono">{file.checksum || 'Not recorded'}</code>
            </div>
            <div>
              <span>Initialization Vector (Base64)</span>
              <code className="mono">{file.iv || 'Not recorded'}</code>
            </div>
          </div>

          <div>
            <h4 style={{ fontSize: '0.9rem', color: 'var(--navy-900)', marginBottom: '8px' }}>
              Share Links ({fileShares.length})
            </h4>
            {fileShares.length === 0 ? (
              <p style={{ fontSize: '0.84rem', color: 'var(--text-muted)' }}>
                No share links have been created for this file yet.
              </p>
            ) : (
              <div className="details-share-list">
                {fileShares.map((s) => (
                  <div key={s.id} className="details-share-row">
                    <div>
                      <strong>{s.label || s.recipientEmail || 'Protected Link'}</strong>
                      <small>
                        {s.downloadCount}/{s.maxDownloads ?? '∞'} downloads •{' '}
                        {formatDateTime(s.expiresAt)}
                      </small>
                    </div>
                    <span className={`badge badge-${s.status}`}>{statusLabel(s.status)}</span>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="details-actions">
            <button type="button" className="btn btn-primary btn-sm" onClick={() => onShare(file)}>
              <IconShare size={14} />
              Share
            </button>
            <button type="button" className="btn btn-outline btn-sm" onClick={() => onDownload(file)}>
              <IconDownloadLimit size={14} />
              Download
            </button>
            {activeCount > 0 && (
              <button type="button" className="btn btn-outline btn-sm" onClick={() => onRevokeAll(file)}>
                <IconRevoke size={14} />
                Revoke Access
              </button>
            )}
            <button
              type="button"
              className="btn btn-danger btn-sm"
              style={{ marginLeft: 'auto' }}
              onClick={() => onDelete(file)}
            >
              <IconTrash size={14} />
              Delete
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
