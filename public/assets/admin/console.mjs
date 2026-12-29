import { $ } from '../shared/dom.mjs';
import { api } from './state.mjs';

let consoleJob = null;
function terminalWrite(line) {
  const box = $('consoleOutput');
  box.textContent += '\n' + line;
  box.scrollTop = box.scrollHeight;
}
$('consoleClear').addEventListener('click', () => {
  $('consoleOutput').textContent = '';
});
$('consoleCancel').addEventListener('click', async () => {
  if (!consoleJob) return;
  try {
    await api('/api/console/cancel', { job_id: consoleJob });
    terminalWrite('[Cancellation requested]');
  } catch (e) {
    terminalWrite('[Error] ' + e.message);
  }
});
$('consoleForm').addEventListener('submit', async e => {
  e.preventDefault();
  const identity = Number($('consoleIdentity').value),
    command = $('consoleCommand').value;
  if (!Number.isInteger(identity) || identity < 1) return terminalWrite('Select an SSH account first.');
  $('consoleCommand').value = '';
  terminalWrite('$ ' + command);
  try {
    const response = await api('/api/console/execute', { identity_id: identity, command });
    consoleJob = response.job_id;
    $('consoleCancel').disabled = false;
    const id = consoleJob;
    let stdoutLength = 0,
      stderrLength = 0,
      finished = false;
    for (let attempt = 0; attempt < 200; attempt++) {
      const j = await api('/api/console/jobs/' + encodeURIComponent(id));
      if (j.stdout && j.stdout.length > stdoutLength) {
        terminalWrite(j.stdout.slice(stdoutLength));
        stdoutLength = j.stdout.length;
      }
      if (j.stderr && j.stderr.length > stderrLength) {
        terminalWrite('[stderr] ' + j.stderr.slice(stderrLength));
        stderrLength = j.stderr.length;
      }
      if (!['queued', 'running', 'cancelling'].includes(j.status)) {
        terminalWrite('[status: ' + j.status + ', exit: ' + j.exit_code + ']');
        finished = true;
        break;
      }
      await new Promise(resolve => setTimeout(resolve, 200));
    }
    if (!finished) terminalWrite('[Polling stopped; check the job status before retrying.]');
  } catch (e) {
    terminalWrite('[Error] ' + e.message);
  } finally {
    consoleJob = null;
    $('consoleCancel').disabled = true;
  }
});
