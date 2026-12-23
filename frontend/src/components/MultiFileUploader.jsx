import { useCallback, useEffect, useRef, useState } from 'react';
import { IconCheck, IconClose, IconFile, IconLock, IconTrash, IconUpload } from './Icons';
import { api } from '../services/api';
import { formatBytes, formatFileType } from '../utils/format';
import { useToast } from '../context/ToastContext';

const DEFAULT_POLICY = {
  maxFileSizeMb: 25,
  maxFilesPerRequest: 10,
  allowedExtensions: [
    '.pdf', '.txt', '.csv', '.json',
    '.png', '.jpg', '.jpeg', '.webp', '.gif',
    '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.zip',
  ],
};

function fileExtension(name = '') {
  const idx = name.lastIndexOf('.');
  return idx >= 0 ? name.slice(idx).toLowerCase() : '';
}

function makeItemId() {
  return `${Date.now()}-${Math.random().toString(36).slice(2, 9)}`;
}

const STATUS_LABELS = {
  queued: 'Queued',
  uploading: 'Uploading',
  success: 'Encrypted & Uploaded',
  error: 'Rejected / Failed',
  cancelled: 'Cancelled',
};

export default function MultiFileUploader({ onUploaded }) {
  const { notify } = useToast();
  const inputRef = useRef(null);
  const abortMapRef = useRef(new Map());

  const [policy, setPolicy] = useState(DEFAULT_POLICY);
  const [dragging, setDragging] = useState(false);
  const [items, setItems] = useState([]);
  const [summary, setSummary] = useState(null);

  useEffect(() => {
    let active = true;
    api
      .getUploadPolicy()
      .then((res) => {
        if (active && res?.maxFileSizeMb) {
          setPolicy({
            maxFileSizeMb: res.maxFileSizeMb,
            maxFilesPerRequest: res.maxFilesPerRequest || 10,
            allowedExtensions: res.allowedExtensions || DEFAULT_POLICY.allowedExtensions,
          });
        }
      })
      .catch(() => {
        // Fallback hints only; the server always enforces the authoritative validation rules.
      });
    return () => {
      active = false;
    };
  }, []);

  // Abort any in-flight uploads if the component unmounts.
  useEffect(() => {
    const map = abortMapRef.current;
    return () => {
      map.forEach((abortFn) => abortFn());
      map.clear();
    };
  }, []);

  const addFiles = useCallback(
    (fileList) => {
      const incoming = Array.from(fileList || []);
      if (incoming.length === 0) return;

      const maxBytes = policy.maxFileSizeMb * 1024 * 1024;
      const allowedSet = new Set(policy.allowedExtensions.map((e) => e.toLowerCase()));

      const newItems = incoming.map((file) => {
        const ext = fileExtension(file.name);
        let status = 'queued';
        let message = 'Ready to upload and encrypt with AES-256-GCM.';

        if (file.size === 0) {
          status = 'error';
          message = 'File is empty (0 bytes) and cannot be uploaded.';
        } else if (file.size > maxBytes) {
          status = 'error';
          message = `Exceeds maximum size limit of ${policy.maxFileSizeMb} MB.`;
        } else if (!ext || !allowedSet.has(ext)) {
          status = 'error';
          message = `Unsupported file type "${ext || 'unknown'}". Allowed: ${policy.allowedExtensions.join(', ')}.`;
        }

        return {
          id: makeItemId(),
          file,
          name: file.name,
          typeLabel: formatFileType(file.type, file.name),
          mimeType: file.type || 'application/octet-stream',
          sizeBytes: file.size,
          progress: 0,
          loadedBytes: 0,
          status,
          message,
        };
      });

      setSummary(null);
      setItems((prev) => [...prev, ...newItems]);
    },
    [policy]
  );

  const updateItem = useCallback((id, patch) => {
    setItems((prev) => prev.map((it) => (it.id === id ? { ...it, ...patch } : it)));
  }, []);

  const uploadSingle = useCallback(
    async (item) => {
      updateItem(item.id, {
        status: 'uploading',
        progress: 0,
        loadedBytes: 0,
        message: 'Uploading to server via Multer...',
      });

      try {
        const res = await api.uploadFileWithProgress(item.file, {
          onRegisterAbort: (abortFn) => {
            abortMapRef.current.set(item.id, abortFn);
          },
          onProgress: ({ loaded, percent }) => {
            updateItem(item.id, {
              progress: percent,
              loadedBytes: loaded,
              message:
                percent >= 100
                  ? 'Encrypting with AES-256-GCM and saving metadata to MongoDB...'
                  : `Uploading... ${percent}%`,
            });
          },
        });

        abortMapRef.current.delete(item.id);
        updateItem(item.id, {
          status: 'success',
          progress: 100,
          loadedBytes: item.sizeBytes,
          message: res.message || 'Encrypted with AES-256-GCM and stored securely.',
        });
        return { ok: true, file: res.file };
      } catch (err) {
        abortMapRef.current.delete(item.id);
        if (err.code === 'aborted') {
          updateItem(item.id, {
            status: 'cancelled',
            message: 'Upload cancelled.',
          });
          return { ok: false, cancelled: true };
        }
        updateItem(item.id, {
          status: 'error',
          message: err.message || 'Server rejected this file.',
        });
        return { ok: false, error: err.message };
      }
    },
    [updateItem]
  );

  const handleUploadAll = async () => {
    const queue = items.filter((it) => it.status === 'queued' || it.status === 'cancelled');
    if (queue.length === 0) return;

    setSummary(null);
    const results = await Promise.all(queue.map((item) => uploadSingle(item)));

    const succeeded = results.filter((r) => r.ok).length;
    const cancelled = results.filter((r) => r.cancelled).length;
    const failed = results.filter((r) => !r.ok && !r.cancelled).length;

    if (succeeded > 0 && onUploaded) {
      onUploaded(results.filter((r) => r.ok).map((r) => r.file));
    }

    const parts = [];
    if (succeeded > 0) parts.push(`${succeeded} uploaded & encrypted`);
    if (failed > 0) parts.push(`${failed} rejected/failed`);
    if (cancelled > 0) parts.push(`${cancelled} cancelled`);

    setSummary({
      type: failed > 0 && succeeded === 0 ? 'error' : 'success',
      text: parts.join(', ') + '.',
    });

    notify({
      title: succeeded > 0 ? 'Upload finished' : 'Upload did not complete',
      message: parts.join(', '),
      type: succeeded > 0 ? 'success' : 'error',
    });
  };

  const handleCancelItem = (id) => {
    const abortFn = abortMapRef.current.get(id);
    if (abortFn) {
      abortFn();
    } else {
      updateItem(id, { status: 'cancelled', message: 'Upload cancelled before starting.' });
    }
  };

  const handleCancelAll = () => {
    abortMapRef.current.forEach((abortFn) => abortFn());
    setItems((prev) =>
      prev.map((it) =>
        it.status === 'uploading' || it.status === 'queued'
          ? { ...it, status: 'cancelled', message: 'Upload cancelled.' }
          : it
      )
    );
  };

  const handleRemoveItem = (id) => {
    const abortFn = abortMapRef.current.get(id);
    if (abortFn) abortFn();
    abortMapRef.current.delete(id);
    setItems((prev) => prev.filter((it) => it.id !== id));
  };

  const handleClearFinished = () => {
    setItems((prev) => prev.filter((it) => it.status === 'uploading' || it.status === 'queued'));
    setSummary(null);
  };

  const activeCount = items.filter((it) => it.status === 'uploading').length;
  const readyCount = items.filter((it) => it.status === 'queued' || it.status === 'cancelled').length;
  const finishedCount = items.filter(
    (it) => it.status === 'success' || it.status === 'error' || it.status === 'cancelled'
  ).length;

  return (
    <div className="uploader-root">
      <div
        className={`dropzone ${dragging ? 'dragging' : ''}`}
        onClick={() => inputRef.current?.click()}
        onDragOver={(e) => {
          e.preventDefault();
          setDragging(true);
        }}
        onDragLeave={() => setDragging(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDragging(false);
          addFiles(e.dataTransfer.files);
        }}
        role="button"
        tabIndex={0}
        onKeyDown={(e) => {
          if (e.key === 'Enter' || e.key === ' ') inputRef.current?.click();
        }}
        aria-label="Drag and drop files here or click to select files from your device"
      >
        <input
          ref={inputRef}
          type="file"
          multiple
          className="sr-only"
          accept={policy.allowedExtensions.join(',')}
          onChange={(e) => {
            addFiles(e.target.files);
            e.target.value = '';
          }}
        />
        <div className="dropzone-icon">
          <IconUpload size={24} />
        </div>
        <strong style={{ display: 'block', color: 'var(--navy-900)', fontSize: '1.05rem' }}>
          Drag &amp; drop multiple files here, or click to select from device
        </strong>
        <span style={{ fontSize: '0.84rem', color: 'var(--text-muted)', display: 'block', marginTop: '6px' }}>
          Max {policy.maxFileSizeMb} MB per file • Server validates type &amp; encrypts with AES-256-GCM
        </span>
        <span className="uploader-ext-hint mono">
          {policy.allowedExtensions.join('  ')}
        </span>
      </div>

      {items.length > 0 && (
        <div className="upload-queue">
          <div className="upload-queue-header">
            <strong>Upload Queue ({items.length})</strong>
            <div className="row-actions">
              {activeCount > 0 && (
                <button type="button" className="btn btn-danger btn-sm" onClick={handleCancelAll}>
                  <IconClose size={14} />
                  Cancel All ({activeCount})
                </button>
              )}
              {finishedCount > 0 && activeCount === 0 && (
                <button type="button" className="btn btn-outline btn-sm" onClick={handleClearFinished}>
                  Clear Finished
                </button>
              )}
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={handleUploadAll}
                disabled={readyCount === 0}
              >
                <IconLock size={14} />
                Upload {readyCount > 0 ? `${readyCount} File(s)` : 'All'}
              </button>
            </div>
          </div>

          <div className="upload-item-list">
            {items.map((item) => (
              <div key={item.id} className={`upload-item upload-item-${item.status}`}>
                <div className="upload-item-top">
                  <div className="file-cell" style={{ minWidth: 0, flex: 1 }}>
                    <div className="file-icon-box">
                      {item.status === 'success' ? <IconCheck size={17} /> : <IconFile size={17} />}
                    </div>
                    <div style={{ minWidth: 0 }}>
                      <div className="file-name" style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        {item.name}
                      </div>
                      <div className="file-meta">
                        {item.typeLabel} ({item.mimeType}) • {formatBytes(item.sizeBytes)}
                      </div>
                    </div>
                  </div>

                  <div className="upload-item-right">
                    <span
                      className={`badge badge-${
                        item.status === 'success'
                          ? 'active'
                          : item.status === 'error'
                          ? 'revoked'
                          : item.status === 'uploading'
                          ? 'info'
                          : item.status === 'cancelled'
                          ? 'expired'
                          : 'warning'
                      }`}
                    >
                      {STATUS_LABELS[item.status]}
                    </span>

                    {item.status === 'uploading' && (
                      <button
                        type="button"
                        className="btn btn-danger btn-sm"
                        onClick={() => handleCancelItem(item.id)}
                      >
                        Cancel
                      </button>
                    )}

                    {(item.status === 'error' || item.status === 'cancelled') && (
                      <button
                        type="button"
                        className="btn btn-outline btn-sm"
                        onClick={() => uploadSingle(item)}
                      >
                        Retry
                      </button>
                    )}

                    {item.status !== 'uploading' && (
                      <button
                        type="button"
                        className="btn btn-ghost btn-sm"
                        onClick={() => handleRemoveItem(item.id)}
                        aria-label={`Remove ${item.name}`}
                      >
                        <IconTrash size={14} />
                      </button>
                    )}
                  </div>
                </div>

                {(item.status === 'uploading' || item.status === 'success') && (
                  <div style={{ marginTop: '10px' }}>
                    <div className="upload-progress-meta">
                      <span>{item.message}</span>
                      <strong className="mono">{item.progress}%</strong>
                    </div>
                    <div className="progress-track">
                      <div
                        className={`progress-fill ${item.status === 'success' ? 'progress-fill-done' : ''}`}
                        style={{ width: `${item.progress}%` }}
                      />
                    </div>
                  </div>
                )}

                {item.status !== 'uploading' && item.status !== 'success' && (
                  <p
                    className={`upload-item-msg ${
                      item.status === 'error' ? 'upload-msg-error' : ''
                    }`}
                  >
                    {item.message}
                  </p>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {summary && (
        <div className={summary.type === 'error' ? 'form-error' : 'form-success'}>
          {summary.text}
        </div>
      )}
    </div>
  );
}
