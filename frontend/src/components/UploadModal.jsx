import { useEffect } from 'react';
import { IconClose } from './Icons';
import MultiFileUploader from './MultiFileUploader';

export default function UploadModal({ open, onClose, onUploaded }) {
  useEffect(() => {
    if (!open) return undefined;
    const onKey = (e) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      className="modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="upload-modal-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="modal-card modal-card-lg" style={{ maxWidth: '680px' }}>
        <div className="modal-header">
          <div>
            <h3 id="upload-modal-title">Upload &amp; Encrypt Files</h3>
            <p>
              Multiple files supported • Validated by Multer &amp; encrypted with AES-256-GCM on
              the server before storage.
            </p>
          </div>
          <button type="button" className="modal-close" onClick={onClose} aria-label="Close modal">
            <IconClose />
          </button>
        </div>

        <div className="modal-body">
          <MultiFileUploader onUploaded={onUploaded} />
        </div>
      </div>
    </div>
  );
}
