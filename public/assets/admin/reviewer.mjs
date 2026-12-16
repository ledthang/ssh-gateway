import { $, settingsEditor, stateLabel } from '../shared/dom.mjs';
import { UI } from '../shared/dialog.mjs';
import { api } from './state.mjs';

const closeSettings = settingsEditor('configureReviewer', () => showReviewer(reviewerState));
let reviewerState = null,
  reviewerBusy = false;
const jevEndpoint = 'https://opencode.ai/inference/systemone/v1/systemone',
  jevModel = 'jev-1.13-free';
function useJevDefaults() {
  $('reviewerEndpoint').value = jevEndpoint;
  $('reviewerModel').value = jevModel;
  $('reviewerDestination').value = '';
  $('reviewerTimeout').value = '2000';
  $('reviewerDecisionMode').value = 'shadow';
  $('reviewerKey').value = '';
  // Never implicitly carry a saved key across destinations. The server also enforces binding.
  const sameDestination = reviewerState?.endpoint === jevEndpoint && !reviewerState?.destination_ip;
  $('reviewerKeyAction').value =
    reviewerState?.has_secret && sameDestination ? 'keep' : reviewerState?.can_store_secret ? 'replace' : 'keep';
}
function updateReviewerForm() {
  const enabled = !!reviewerState && !reviewerBusy,
    custom = $('reviewerMode').value === 'custom',
    replacement = $('reviewerKeyAction').value === 'replace';
  $('reviewerMode').disabled = !enabled;
  $('reviewerJevDefaults').hidden = $('reviewerProtocol').value !== 'systemone';
  $('reviewerJevDefaults').disabled = !enabled || !custom;
  $('reviewerEndpoint').placeholder =
    $('reviewerProtocol').value === 'systemone'
      ? 'https://review.example.com/v1/systemone'
      : 'https://review.example.com/v1/chat/completions';
  $('reviewerFields').hidden = !custom;
  $('reviewerFields').disabled = !enabled || !custom;
  $('reviewerKeyField').hidden = !replacement;
  $('reviewerKey').disabled = !replacement || !reviewerState?.can_store_secret;
  $('reviewerKey').required = replacement && !!reviewerState?.can_store_secret;
  $('reviewerKeyAction').options[1].disabled = !reviewerState?.can_store_secret;
  $('reviewerEndpoint').required = custom;
  $('reviewerModel').required = custom;
  $('reviewerTimeout').required = custom;
  $('configureReviewer').disabled = reviewerBusy || !reviewerState;
  $('reviewerForm').querySelector('[type=submit]').disabled = !enabled;
  $('reviewerTest').disabled = !enabled || !reviewerState.enabled;
  $('reviewerRemoveKey').hidden = custom || !reviewerState?.has_secret;
  $('reviewerRemoveKey').disabled = !enabled;
}
function showReviewer(state) {
  const mode = state.enabled ? (state.review_mode === 'shadow' ? 'Shadow' : 'Enabled') : 'Disabled';
  $('reviewerSummary').replaceChildren(stateLabel(mode, 'span'));
  if (state.enabled) $('reviewerSummary').append(' ' + state.model);
  reviewerState = state;
  const limits = state.systemone_limits;
  $('reviewerPolicyVersion').textContent =
    'Policy ' +
    state.policy_revision +
    ' · ' +
    (limits
      ? 'All signals must pass: APPROVE, confidence ≥ ' +
        limits.confidence_min +
        ', policy allowance ≥ ' +
        limits.policy_allows_min +
        ', blast radius ≤ ' +
        limits.blast_radius_max +
        ', injection, secrets and outbound each < ' +
        limits.other_signal_max +
        ' (fixed security limits)'
      : 'maximum auto-approval risk ' + state.max_auto_risk + '/100 (fixed security limit)');
  $('reviewerMode').value = state.mode;
  $('reviewerProtocol').value = state.protocol || 'chat-completions';
  $('reviewerDecisionMode').value = state.review_mode || 'enforce';
  $('reviewerEndpoint').value = state.endpoint || '';
  $('reviewerDestination').value = state.destination_ip || '';
  $('reviewerMigration').hidden = !state.migration_pending;
  $('reviewerModel').value = state.model || '';
  $('reviewerTimeout').value = state.timeout_ms;
  $('reviewerKeyAction').value = 'keep';
  $('reviewerKey').value = '';
  $('reviewerKeyHint').textContent = state.can_store_secret
    ? state.secret_unavailable
      ? 'Saved key cannot be decrypted. Remove or replace it.'
      : state.has_secret
        ? 'A key is configured and will not be displayed.'
        : 'No key is configured.'
    : 'Settings encryption key is unavailable. Check the data volume or restore the key.';
  updateReviewerForm();
}
async function reviewerTask(fn, message) {
  if (reviewerBusy) return;
  reviewerBusy = true;
  updateReviewerForm();
  const status = $('reviewerStatus');
  status.classList.remove('error');
  status.textContent = message;
  try {
    status.textContent = await fn();
  } catch (error) {
    status.classList.add('error');
    status.textContent = error.message;
  } finally {
    reviewerBusy = false;
    updateReviewerForm();
  }
}
function loadReviewer() {
  closeSettings();
  return reviewerTask(async () => {
    showReviewer(await api('/api/settings/reviewer'));
    return reviewerState.enabled
      ? reviewerState.review_mode === 'shadow'
        ? 'Shadow reviewer ready. Decisions never authorize commands.'
        : 'Reviewer ready.'
      : 'Reviewer inactive. Requests that need review remain pending.';
  }, 'Loading reviewer settings…');
}
$('reviewerMode').addEventListener('change', () => {
  if (
    $('reviewerMode').value === 'custom' &&
    reviewerState?.mode === 'disabled' &&
    $('reviewerProtocol').value === 'systemone'
  )
    $('reviewerDecisionMode').value = 'shadow';
  updateReviewerForm();
});
$('reviewerProtocol').addEventListener('change', () => {
  $('reviewerDecisionMode').value = 'shadow';
  if (
    $('reviewerProtocol').value === 'systemone' &&
    !$('reviewerEndpoint').value &&
    !$('reviewerModel').value &&
    !$('reviewerDestination').value &&
    !reviewerState?.has_secret
  )
    useJevDefaults();
  updateReviewerForm();
});
$('reviewerJevDefaults').addEventListener('click', () => {
  if (!reviewerBusy && $('reviewerProtocol').value === 'systemone') {
    useJevDefaults();
    updateReviewerForm();
  }
});
$('reviewerKeyAction').addEventListener('change', () => {
  $('reviewerKey').value = '';
  updateReviewerForm();
});
$('reviewerForm').addEventListener('submit', e => {
  e.preventDefault();
  const mode = $('reviewerMode').value,
    data = { mode, revision: reviewerState.revision };
  if (mode === 'custom') {
    data.endpoint = $('reviewerEndpoint').value;
    data.model = $('reviewerModel').value;
    data.destination_ip = $('reviewerDestination').value.trim() || null;
    data.timeout_ms = Number($('reviewerTimeout').value);
    data.protocol = $('reviewerProtocol').value;
    data.review_mode = $('reviewerDecisionMode').value;
    if ($('reviewerKeyAction').value === 'replace') data.secret = $('reviewerKey').value;
    if ($('reviewerKeyAction').value === 'remove') data.secret = null;
  }
  $('reviewerKey').value = '';
  void reviewerTask(async () => {
    showReviewer(await api('/api/settings/reviewer', data));
    return 'Settings saved.';
  }, 'Saving reviewer settings…');
});
$('reviewerRemoveKey').addEventListener('click', async () => {
  if (reviewerBusy || !reviewerState?.has_secret || $('reviewerMode').value !== 'disabled') return;
  if (
    !(await UI.confirm(
      'Remove saved provider key?',
      'This deletes the saved encrypted credential and disables automated approval.'
    ))
  )
    return;
  void reviewerTask(async () => {
    showReviewer(
      await api('/api/settings/reviewer', { mode: 'disabled', secret: null, revision: reviewerState.revision })
    );
    return 'Saved key removed.';
  }, 'Removing saved key…');
});
$('reviewerTest').addEventListener(
  'click',
  () =>
    void reviewerTask(async () => {
      const result = await api('/api/settings/reviewer/test', { revision: reviewerState.revision });
      if (!result.ok) throw new Error(result.error);
      return 'Saved connection and model test passed.';
    }, 'Testing the saved connection…')
);
updateReviewerForm();

export { loadReviewer };
