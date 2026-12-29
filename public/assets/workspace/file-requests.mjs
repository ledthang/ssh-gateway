import { MAX_TRANSFER_BYTES } from './file-model.mjs';

// Owns in-flight operations only. The controller owns the active pane context.
const labels = Object.freeze({
  list: 'Loading directory…',
  download: 'Downloading…',
  preview: 'Reading preview…',
  edit: 'Opening text file…',
  save: 'Saving text file…',
  upload: 'Waiting for gateway registration…',
  rename: 'Renaming…',
  remove: 'Deleting…',
  chmod: 'Changing permissions…',
  mkdir: 'Creating folder…'
});

const transferId = () =>
  Array.from(globalThis.crypto.getRandomValues(new Uint8Array(16)), byte => byte.toString(16).padStart(2, '0')).join(
    ''
  );

function validProgress(value) {
  return (
    !!value &&
    ['opening', 'writing', 'reading', 'publishing'].includes(value.phase) &&
    Number.isSafeInteger(value.bytes) &&
    value.bytes >= 0 &&
    value.bytes <= MAX_TRANSFER_BYTES &&
    (value.total === null ||
      (Number.isSafeInteger(value.total) && value.total >= value.bytes && value.total <= MAX_TRANSFER_BYTES)) &&
    ((value.phase !== 'writing' && value.phase !== 'publishing') || value.total !== null)
  );
}

export function createFileRequests({
  api,
  download,
  capture,
  isCurrent,
  onChange,
  isVisible = () => true,
  pollInterval = 800
}) {
  const pending = new Map();
  function pendingFor(session) {
    return pending.get(session);
  }
  function wire(operation) {
    return {
      identity_id: operation.context.identity,
      session_id: operation.context.session,
      transfer_id: operation.transferId
    };
  }
  function record(operation, p) {
    if (!validProgress(p) || p.bytes < (operation.progress?.bytes ?? 0)) return;
    const now = globalThis.performance.now(),
      previous = operation.progress;
    operation.rate =
      previous && previous.phase === p.phase && now > operation.sampleTime
        ? Math.round((1000 * (p.bytes - previous.bytes)) / (now - operation.sampleTime))
        : 0;
    operation.sampleTime = now;
    operation.progress = p;
    operation.misses = 0;
    onChange();
  }
  function poll(operation) {
    const active = () => pending.get(operation.context.session) === operation && isCurrent(operation.context);
    operation.timer = setTimeout(async () => {
      if (!active()) return;
      if (isVisible() && !operation.cancelling) {
        try {
          const p = await api('/api/sftp/transfer-status', wire(operation));
          if (!active()) return;
          record(operation, p);
          if (operation.progress?.phase === 'publishing') return;
        } catch (error) {
          if (!active()) return;
          operation.rate = 0;
          if (++operation.misses >= 3 || error.status === 401 || error.status === 403) {
            operation.misses = 3;
            onChange();
          }
          if (error.status === 401 || error.status === 403) return;
        }
      }
      if (active()) poll(operation);
    }, pollInterval);
  }
  async function run(action, extra = {}) {
    const context = capture();
    if (!context) throw Error('Connect to a host and open Files first');
    if (!Object.hasOwn(labels, action)) throw Error('Unsupported file operation');
    if (pending.has(context.session)) throw Error('File operation already running');
    const id = action === 'upload' || action === 'download' ? transferId() : null;
    const operation = {
      controller: action === 'upload' ? new AbortController() : null,
      misses: 0,
      label: labels[action],
      transferId: id,
      cancelling: false,
      context,
      progress: null,
      timer: null,
      done: Promise.resolve().then(() => {
        if (!isCurrent(context)) throw Error('File context changed before dispatch');
        // Caller parameters cannot replace the bound session or SSH identity.
        const payload = {
          ...extra,
          path: extra.path ?? context.dir,
          identity_id: context.identity,
          session_id: context.session,
          ...(id ? { transfer_id: id } : {})
        };
        if (action === 'download' && download)
          return download(payload, p => {
            if (isCurrent(context)) record(operation, p);
          });
        return api('/api/sftp/' + action, payload, operation.controller?.signal);
      })
    };
    pending.set(context.session, operation);
    if (id && !(action === 'download' && download)) poll(operation);
    onChange();
    try {
      return await operation.done;
    } catch (error) {
      if (operation.controller?.signal.aborted)
        throw Object.assign(
          Error('Browser upload stopped. Remote outcome unknown. Check the destination before retrying.'),
          { localAbort: true }
        );
      throw error;
    } finally {
      clearTimeout(operation.timer);
      pending.delete(context.session);
      onChange();
    }
  }
  async function cancel() {
    const context = capture();
    const operation = context && pending.get(context.session);
    if (
      !operation?.transferId ||
      operation.progress?.phase === 'publishing' ||
      operation.cancelling ||
      !isCurrent(operation.context)
    )
      return;
    operation.cancelling = true;
    onChange();
    if (operation.controller && !operation.progress) {
      operation.controller.abort();
      return;
    }
    try {
      await api('/api/sftp/cancel', wire(operation));
    } catch (error) {
      operation.cancelling = false;
      onChange();
      if (pending.get(context.session) === operation && isCurrent(operation.context)) throw error;
    }
  }
  return { run, pendingFor, cancel };
}
