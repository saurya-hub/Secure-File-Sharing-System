import { useEffect, useState } from 'react';
import { IconCheck, IconClose, IconCopy, IconRevoke, IconShare } from './Icons';
import { api } from '../services/api';
import { getVaultKey } from '../utils/crypto';
import { copyToClipboard, formatDateTime, statusLabel } from '../utils/format';
import { useToast } from '../context/ToastContext';

function defaultExpiryLocal() {
  const dt = new Date(Date.now() + 24 * 60 * 60 * 1000);
  dt.setMinutes(dt.getMinutes() - dt.getTimezoneOffset());
  return dt.toISOString().slice(0, 16);
}

function minExpiryLocal() {
  const dt = new Date(Date.now() + 5 * 60 * 1000);
  dt.setMinutes(dt.getMinutes() - dt.getTimezoneOffset());
  return dt.toISOString().slice(0, 16);
}

export default function ShareModal({ file, files = [], onClose, onCreated }) {
  const { notify } = useToast();

  const fileOptions = files.length > 0 ? files : file ? [file] : [];
  const [selectedFileId, setSelectedFileId] = useState(file?.id || '');
  const [recipients, setRecipients] = useState([]);
  const [loadingRecipients, setLoadingRecipients] = useState(true);
  const [recipientEmail, setRecipientEmail] = useState('');
  const [expiresAtLocal, setExpiresAtLocal] = useState(defaultExpiryLocal);
  const [maxDownloads, setMaxDownloads] = useState('5');
  const [message, setMessage] = useState('');
  const [creating, setCreating] = useState(false);
  const [revoking, setRevoking] = useState(false);
  const [error, setError] = useState('');
  const [createdShare, setCreatedShare] = useState(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!file) return;
    setSelectedFileId(file.id);
    setCreatedShare(null);
    setError('');
    setCopied(false);
    setExpiresAtLocal(defaultExpiryLocal());
  }, [file]);

  useEffect(() => {
    if (!file) return undefined;
    let active = true;
    setLoadingRecipients(true);
    api
      .listRecipients()
      .then((res) => {
        if (!active) return;
        const list = res.recipients || [];
        setRecipients(list);
        if (list.length > 0) {
          setRecipientEmail((prev) => prev || list[0].email);
        }
      })
      .catch((err) => {
        if (active) setError(err.message);
      })
      .finally(() => {
        if (active) setLoadingRecipients(false);
      });
    return () => {
      active = false;
    };
  }, [file]);

  if (!file) return null;

  const activeFile = fileOptions.find((f) => f.id === selectedFileId) || file;
  const vaultKey = activeFile?.clientEncrypted ? getVaultKey(activeFile.id) : null;

  const buildShareUrl = (share) => {
    const base = `${window.location.origin}/share/${share.token}`;
    return vaultKey ? `${base}#key=${vaultKey}` : base;
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');

    if (!recipientEmail) {
      setError('Please select a registered recipient email address.');
      return;
    }
    if (!selectedFileId) {
      setError('Please select a file to share.');
      return;
    }
    const expiryDate = new Date(expiresAtLocal);
    if (!expiresAtLocal || Number.isNaN(expiryDate.getTime()) || expiryDate.getTime() <= Date.now()) {
      setError('Please choose an expiry date and time in the future.');
      return;
    }
    const limitNum = Number(maxDownloads);
    if (!Number.isInteger(limitNum) || limitNum < 1 || limitNum > 10000) {
      setError('Maximum download limit must be a whole number between 1 and 10,000.');
      return;
    }

    const matchedRecipient = recipients.find((r) => r.email === recipientEmail);
    setCreating(true);
    try {
      const res = await api.createShare(selectedFileId, {
        fileId: selectedFileId,
        recipientId: matchedRecipient?.id || '',
        recipientEmail,
        expiresAt: expiryDate.toISOString(),
        maxDownloads: limitNum,
        message: message.trim(),
      });
      setCreatedShare(res.share);
      onCreated(res.share);
      notify({
        title: 'Secure link generated',
        message: `Restricted exclusively to ${res.share.recipientEmail}.`,
        type: 'success',
      });
    } catch (err) {
      setError(err.message);
    } finally {
      setCreating(false);
    }
  };

  const handleCopy = async () => {
    if (!createdShare) return;
    await copyToClipboard(buildShareUrl(createdShare));
    setCopied(true);
    notify({ title: 'Link copied', message: 'Secure link copied to clipboard.', type: 'success' });
    setTimeout(() => setCopied(false), 2000);
  };

  const handleRevoke = async () => {
    if (!createdShare || createdShare.revoked) return;
    setRevoking(true);
    setError('');
    try {
      const res = await api.revokeShare(createdShare.id);
      setCreatedShare(res.share);
      onCreated(res.share);
      notify({
        title: 'Access revoked',
        message: 'This sharing token is immediately invalidated on the server.',
        type: 'success',
      });
    } catch (err) {
      setError(err.message);
    } finally {
      setRevoking(false);
    }
  };

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="share-modal-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="modal-card modal-card-lg" style={{ maxWidth: '600px' }}>
        <div className="modal-header">
          <div>
            <h3 id="share-modal-title">
              {createdShare ? 'Secure Share Link Generated' : 'Share Encrypted File'}
            </h3>
            <p>
              {createdShare
                ? `Access enforced on backend exclusively for ${createdShare.recipientEmail}`
                : 'Generate a cryptographically random token bound strictly to one registered recipient.'}
            </p>
          </div>
          <button type="button" className="modal-close" onClick={onClose} aria-label="Close modal">
            <IconClose />
          </button>
        </div>

        <div className="modal-body">
          {createdShare ? (
            <div className="share-result-box">
              <div className={createdShare.status === 'active' ? 'form-success' : 'form-error'}>
                {createdShare.status === 'active'
                  ? `Token active and locked to ${createdShare.recipientEmail}. Any other account or unauthenticated request will be rejected by the backend (401/403).`
                  : 'Access has been revoked. All future attempts with this token are blocked.'}
              </div>

              <div className="copy-field">
                <span title={buildShareUrl(createdShare)}>{buildShareUrl(createdShare)}</span>
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  onClick={handleCopy}
                  disabled={createdShare.status !== 'active'}
                >
                  {copied ? <IconCheck size={15} /> : <IconCopy size={15} />}
                  {copied ? 'Copied' : 'Copy Link'}
                </button>
              </div>

              <div className="share-meta-grid">
                <div className="share-meta-item">
                  <span>Recipient</span>
                  <strong>{createdShare.recipientEmail}</strong>
                </div>
                <div className="share-meta-item">
                  <span>Access Status</span>
                  <strong>
                    <span className={`badge badge-${createdShare.status}`}>
                      {statusLabel(createdShare.status)}
                    </span>
                  </strong>
                </div>
                <div className="share-meta-item">
                  <span>Expiry Time</span>
                  <strong>{formatDateTime(createdShare.expiresAt)}</strong>
                </div>
                <div className="share-meta-item">
                  <span>Downloads (Current / Limit)</span>
                  <strong>
                    {createdShare.downloadCount} / {createdShare.maxDownloads}
                  </strong>
                </div>
                <div className="share-meta-item">
                  <span>Owner ID</span>
                  <strong className="mono" style={{ fontSize: '0.78rem' }}>
                    {createdShare.ownerId}
                  </strong>
                </div>
                <div className="share-meta-item">
                  <span>Recipient ID</span>
                  <strong className="mono" style={{ fontSize: '0.78rem' }}>
                    {createdShare.recipientId}
                  </strong>
                </div>
              </div>

              {error && <div className="form-error">{error}</div>}

              <div style={{ display: 'flex', justifyContent: 'space-between', gap: '10px', flexWrap: 'wrap' }}>
                {createdShare.status === 'active' ? (
                  <button
                    type="button"
                    className="btn btn-danger"
                    onClick={handleRevoke}
                    disabled={revoking}
                  >
                    <IconRevoke size={16} />
                    {revoking ? 'Revoking...' : 'Revoke Access'}
                  </button>
                ) : (
                  <span />
                )}

                <div style={{ display: 'flex', gap: '10px' }}>
                  <button type="button" className="btn btn-outline" onClick={onClose}>
                    Done
                  </button>
                  <button
                    type="button"
                    className="btn btn-navy"
                    onClick={handleCopy}
                    disabled={createdShare.status !== 'active'}
                  >
                    <IconCopy size={15} />
                    Copy Link
                  </button>
                </div>
              </div>
            </div>
          ) : (
            <form onSubmit={handleSubmit} className="contact-form">
              <div className="form-group">
                <label className="form-label" htmlFor="share-recipient-select">
                  Select Recipient (Registered Email)
                </label>
                {loadingRecipients ? (
                  <input className="form-input" value="Loading registered recipients..." disabled />
                ) : recipients.length === 0 ? (
                  <div className="form-error">
                    No registered Recipient accounts exist yet. Ask your recipient to register with
                    the Recipient role first.
                  </div>
                ) : (
                  <select
                    id="share-recipient-select"
                    className="form-select"
                    value={recipientEmail}
                    onChange={(e) => setRecipientEmail(e.target.value)}
                    required
                  >
                    {recipients.map((r) => (
                      <option key={r.id} value={r.email}>
                        {r.email} — {r.fullName} (@{r.username})
                      </option>
                    ))}
                  </select>
                )}
              </div>

              <div className="form-group">
                <label className="form-label" htmlFor="share-file-select">
                  File Selection
                </label>
                <select
                  id="share-file-select"
                  className="form-select"
                  value={selectedFileId}
                  onChange={(e) => setSelectedFileId(e.target.value)}
                  required
                >
                  {fileOptions.map((f) => (
                    <option key={f.id} value={f.id}>
                      {f.name}
                    </option>
                  ))}
                </select>
              </div>

              <div className="form-row">
                <div className="form-group">
                  <label className="form-label" htmlFor="share-expiry-dt">
                    Expiry Date and Time
                  </label>
                  <input
                    id="share-expiry-dt"
                    type="datetime-local"
                    className="form-input"
                    min={minExpiryLocal()}
                    value={expiresAtLocal}
                    onChange={(e) => setExpiresAtLocal(e.target.value)}
                    required
                  />
                </div>

                <div className="form-group">
                  <label className="form-label" htmlFor="share-limit">
                    Maximum Download Limit
                  </label>
                  <input
                    id="share-limit"
                    type="number"
                    min="1"
                    max="10000"
                    className="form-input"
                    value={maxDownloads}
                    onChange={(e) => setMaxDownloads(e.target.value)}
                    required
                  />
                </div>
              </div>

              <div className="form-group">
                <label className="form-label" htmlFor="share-message">
                  Optional Message
                </label>
                <textarea
                  id="share-message"
                  className="form-textarea"
                  style={{ minHeight: '86px' }}
                  placeholder="Add an optional note for the recipient..."
                  value={message}
                  onChange={(e) => setMessage(e.target.value)}
                  maxLength={500}
                />
              </div>

              {error && <div className="form-error">{error}</div>}

              <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '10px', marginTop: '6px' }}>
                <button type="button" className="btn btn-outline" onClick={onClose}>
                  Cancel
                </button>
                <button
                  type="submit"
                  className="btn btn-primary"
                  disabled={creating || recipients.length === 0}
                >
                  {creating ? (
                    <>
                      <span className="spinner" aria-hidden="true" />
                      Generating...
                    </>
                  ) : (
                    <>
                      <IconShare size={17} />
                      Generate Secure Link
                    </>
                  )}
                </button>
              </div>
            </form>
          )}
        </div>
      </div>
    </div>
  );
}
