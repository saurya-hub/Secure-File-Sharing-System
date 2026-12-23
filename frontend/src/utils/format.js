export function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB'];
  const exp = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const value = bytes / 1024 ** exp;
  return `${value.toFixed(value >= 10 || exp === 0 ? 0 : 1)} ${units[exp]}`;
}

export function formatDateTime(iso) {
  if (!iso) return 'Never';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return '—';
  return date.toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function formatRelativeTime(iso) {
  if (!iso) return '—';
  const diffSec = Math.floor((Date.now() - new Date(iso).getTime()) / 1000);
  if (diffSec < 60) return 'Just now';
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m ago`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h ago`;
  return `${Math.floor(diffSec / 86400)}d ago`;
}

export function formatExpiryRemaining(iso) {
  if (!iso) return 'No expiry';
  const diffMs = new Date(iso).getTime() - Date.now();
  if (diffMs <= 0) return 'Expired';
  const hours = Math.floor(diffMs / 3600000);
  if (hours < 1) return `${Math.max(1, Math.floor(diffMs / 60000))}m left`;
  if (hours < 48) return `${hours}h left`;
  return `${Math.floor(hours / 24)}d left`;
}

export function formatFileType(mimeType = '', fileName = '') {
  const mime = String(mimeType).toLowerCase();
  if (mime.includes('pdf')) return 'PDF Document';
  if (mime.includes('image/')) return `${mime.split('/')[1].toUpperCase()} Image`;
  if (mime.includes('video/')) return 'Video';
  if (mime.includes('audio/')) return 'Audio';
  if (mime.includes('zip') || mime.includes('compressed') || mime.includes('tar')) return 'Archive';
  if (mime.includes('wordprocessingml') || mime.includes('msword')) return 'Word Doc';
  if (mime.includes('spreadsheetml') || mime.includes('excel') || mime.includes('csv')) return 'Spreadsheet';
  if (mime.includes('presentationml') || mime.includes('powerpoint')) return 'Presentation';
  if (mime.includes('json')) return 'JSON';
  if (mime.startsWith('text/')) return 'Text File';
  const extMatch = String(fileName).match(/\.([a-zA-Z0-9]{1,8})$/);
  return extMatch ? `${extMatch[1].toUpperCase()} File` : 'Binary File';
}

export function statusLabel(status) {
  switch (status) {
    case 'active':
      return 'Active';
    case 'shared':
      return 'Shared';
    case 'private':
      return 'Private';
    case 'pending':
      return 'Pending';
    case 'approved':
      return 'Approved';
    case 'denied':
      return 'Denied';
    case 'expired':
      return 'Expired';
    case 'limit_reached':
      return 'Limit Reached';
    case 'revoked':
      return 'Revoked';
    case 'success':
      return 'Allowed';
    case 'blocked':
      return 'Blocked';
    default:
      return 'Info';
  }
}

export async function copyToClipboard(text) {
  if (navigator.clipboard?.writeText) {
    await navigator.clipboard.writeText(text);
    return true;
  }
  const textarea = document.createElement('textarea');
  textarea.value = text;
  textarea.style.position = 'fixed';
  textarea.style.opacity = '0';
  document.body.appendChild(textarea);
  textarea.select();
  const ok = document.execCommand('copy');
  textarea.remove();
  return ok;
}
