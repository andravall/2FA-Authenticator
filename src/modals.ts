import type { Account, Locale } from './types.js';
import { t } from './i18n.js';
import { buildOtpAuthUri } from './otpauth.js';
import { renderQrToCanvas } from './qr-encode.js';

export function cloneTpl(id: string): Element {
  const tpl = document.querySelector<HTMLTemplateElement>(`#${id}`);
  const node = tpl?.content.firstElementChild?.cloneNode(true);
  if (!node) throw new Error(`Missing template #${id}`);
  return node as Element;
}

let activeOnClose: (() => void) | undefined;

export function closeModal(): void {
  const backdrop = document.querySelector<HTMLElement>('#modal-backdrop');
  const body = document.querySelector<HTMLElement>('#modal-body');
  if (backdrop) backdrop.hidden = true;
  if (body) body.replaceChildren();
  if (activeOnClose) {
    const fn = activeOnClose;
    activeOnClose = undefined;
    fn();
  }
}

export function openModal(title: string, content: Node, onClose?: () => void): void {
  const backdrop = document.querySelector<HTMLElement>('#modal-backdrop')!;
  const titleEl = document.querySelector<HTMLElement>('#modal-title')!;
  const bodyEl = document.querySelector<HTMLElement>('#modal-body')!;
  activeOnClose = onClose;
  titleEl.textContent = title;
  bodyEl.replaceChildren(content);
  backdrop.hidden = false;
}

export interface AccountActionCallbacks {
  canMoveUp: boolean;
  canMoveDown: boolean;
  onCopyCode: () => void;
  onShowQr: () => void;
  onCopyUri: () => void;
  onEdit: () => void;
  onMoveUp: () => void;
  onMoveDown: () => void;
  onDelete: () => void;
}

export function showAccountMenuModal(
  account: Account,
  locale: Locale,
  cb: AccountActionCallbacks
): void {
  const wrap = document.createElement('div');
  wrap.className = 'sheet-menu';

  const addItem = (iconId: string, label: string, handler: () => void, danger = false) => {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = danger ? 'sheet-item is-danger' : 'sheet-item';
    const span = document.createElement('span');
    span.textContent = label;
    btn.append(cloneTpl(iconId), span);
    btn.addEventListener('click', () => {
      closeModal();
      handler();
    });
    wrap.append(btn);
  };

  addItem('tpl-icon-qr', t(locale, 'actionShowQr'), cb.onShowQr);
  addItem('tpl-icon-edit', t(locale, 'actionEdit'), cb.onEdit);
  addItem('tpl-icon-copy', t(locale, 'actionCopyUri'), cb.onCopyUri);
  if (cb.canMoveUp) addItem('tpl-icon-up', t(locale, 'actionMoveUp'), cb.onMoveUp);
  if (cb.canMoveDown) addItem('tpl-icon-down', t(locale, 'actionMoveDown'), cb.onMoveDown);
  addItem('tpl-icon-trash', t(locale, 'actionDelete'), cb.onDelete, true);

  const label = account.issuer ? `${account.issuer} · ${account.accountName}` : account.accountName;
  openModal(label, wrap);
}

export function showAccountQrModal(
  account: Account,
  locale: Locale,
  onCopyUri: (uri: string) => void,
  onDownloadPng: (canvas: HTMLCanvasElement, filename: string) => void
): void {
  const wrap = document.createElement('div');
  wrap.className = 'tab-panel';

  const desc = document.createElement('p');
  desc.className = 'muted small-copy';
  desc.textContent = t(locale, 'qrAccountDesc');

  const stage = document.createElement('div');
  stage.className = 'qr-stage';
  const canvas = document.createElement('canvas');
  canvas.className = 'qr-canvas';
  stage.append(canvas);

  const uri = buildOtpAuthUri(account);
  renderQrToCanvas(canvas, uri, 220, 'M');

  const row = document.createElement('div');
  row.className = 'btn-row';

  const dlBtn = document.createElement('button');
  dlBtn.type = 'button';
  dlBtn.className = 'btn btn-primary flex-1';
  dlBtn.append(cloneTpl('tpl-icon-download'), document.createTextNode(t(locale, 'exportDownloadPng')));
  dlBtn.addEventListener('click', () => {
    const safeName = (account.issuer || account.accountName || 'account').replace(/[^a-z0-9_-]/gi, '-').toLowerCase();
    onDownloadPng(canvas, `qr-${safeName}.png`);
  });

  const copyBtn = document.createElement('button');
  copyBtn.type = 'button';
  copyBtn.className = 'btn btn-secondary flex-1';
  copyBtn.append(cloneTpl('tpl-icon-copy'), document.createTextNode(t(locale, 'exportCopyUri')));
  copyBtn.addEventListener('click', () => onCopyUri(uri));

  row.append(dlBtn, copyBtn);
  wrap.append(desc, stage, row);

  const title = account.issuer ? `${account.issuer} — ${t(locale, 'qrAccountTitle')}` : t(locale, 'qrAccountTitle');
  openModal(title, wrap);
}

export function showEditAccountModal(
  account: Account,
  locale: Locale,
  onSave: (issuer: string, accountName: string, favorite: boolean) => Promise<void>
): void {
  const form = document.createElement('form');
  form.className = 'stack-form';

  const makeField = (labelText: string, value: string, maxLength: number, required: boolean) => {
    const label = document.createElement('label');
    label.className = 'field';
    const span = document.createElement('span');
    span.textContent = labelText;
    const input = document.createElement('input');
    input.type = 'text';
    input.value = value;
    input.maxLength = maxLength;
    input.required = required;
    label.append(span, input);
    return { label, input };
  };

  const issuerField = makeField(t(locale, 'manualIssuer'), account.issuer, 200, true);
  const nameField = makeField(t(locale, 'manualAccount'), account.accountName, 300, true);

  const favLabel = document.createElement('label');
  favLabel.className = 'toggle-row';
  const favText = document.createElement('span');
  favText.textContent = t(locale, 'filterFav');
  const favCheck = document.createElement('input');
  favCheck.type = 'checkbox';
  favCheck.className = 'switch';
  favCheck.checked = account.favorite;
  favLabel.append(favText, favCheck);

  const actions = document.createElement('div');
  actions.className = 'btn-row';
  const saveBtn = document.createElement('button');
  saveBtn.type = 'submit';
  saveBtn.className = 'btn btn-primary flex-1';
  saveBtn.textContent = t(locale, 'editSave');
  const cancelBtn = document.createElement('button');
  cancelBtn.type = 'button';
  cancelBtn.className = 'btn btn-secondary';
  cancelBtn.textContent = t(locale, 'btnCancel');
  cancelBtn.addEventListener('click', closeModal);
  actions.append(saveBtn, cancelBtn);

  form.append(issuerField.label, nameField.label, favLabel, actions);
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const nextName = nameField.input.value.trim();
    const nextIssuer = issuerField.input.value.trim();
    if (!nextName || !nextIssuer) return;
    await onSave(nextIssuer, nextName, favCheck.checked);
    closeModal();
  });

  openModal(t(locale, 'editTitle'), form);
  nameField.input.focus();
}

export function showDeleteAccountModal(
  account: Account,
  locale: Locale,
  onConfirm: () => Promise<void>
): void {
  const wrap = document.createElement('div');
  wrap.className = 'stack-form';

  const desc = document.createElement('p');
  desc.className = 'small-copy';
  const display = account.issuer ? `${account.issuer} (${account.accountName})` : account.accountName;
  desc.textContent = t(locale, 'confirmDeleteDesc', { name: display });

  const row = document.createElement('div');
  row.className = 'btn-row';
  const confirmBtn = document.createElement('button');
  confirmBtn.type = 'button';
  confirmBtn.className = 'btn btn-danger flex-1';
  confirmBtn.textContent = t(locale, 'confirmDeleteBtn');
  confirmBtn.addEventListener('click', async () => {
    await onConfirm();
    closeModal();
  });

  const cancelBtn = document.createElement('button');
  cancelBtn.type = 'button';
  cancelBtn.className = 'btn btn-secondary';
  cancelBtn.textContent = t(locale, 'btnCancel');
  cancelBtn.addEventListener('click', closeModal);

  row.append(confirmBtn, cancelBtn);
  wrap.append(desc, row);
  openModal(t(locale, 'confirmDeleteTitle'), wrap);
}

export function showResetVaultModal(locale: Locale, onConfirm: () => Promise<void>): void {
  const form = document.createElement('form');
  form.className = 'stack-form';

  const desc = document.createElement('p');
  desc.className = 'warn-banner';
  desc.textContent = t(locale, 'confirmResetDesc');

  const label = document.createElement('label');
  label.className = 'field';
  const span = document.createElement('span');
  span.textContent = t(locale, 'confirmResetInputLabel');
  const input = document.createElement('input');
  input.type = 'text';
  input.autocomplete = 'off';
  input.required = true;
  label.append(span, input);

  const keyword = t(locale, 'confirmResetKeyword');
  const submitBtn = document.createElement('button');
  submitBtn.type = 'submit';
  submitBtn.className = 'btn btn-danger flex-1';
  submitBtn.textContent = t(locale, 'confirmResetBtn');
  submitBtn.disabled = true;

  input.addEventListener('input', () => {
    submitBtn.disabled = input.value.trim().toUpperCase() !== keyword;
  });

  const cancelBtn = document.createElement('button');
  cancelBtn.type = 'button';
  cancelBtn.className = 'btn btn-secondary';
  cancelBtn.textContent = t(locale, 'btnCancel');
  cancelBtn.addEventListener('click', closeModal);

  const row = document.createElement('div');
  row.className = 'btn-row';
  row.append(submitBtn, cancelBtn);

  form.append(desc, label, row);
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    if (input.value.trim().toUpperCase() !== keyword) return;
    await onConfirm();
    closeModal();
  });

  openModal(t(locale, 'confirmResetTitle'), form);
  input.focus();
}

export function showRestoreBackupModal(
  locale: Locale,
  preloadedJson: string | null,
  onRestore: (jsonText: string, backupPassword: string) => Promise<void>
): void {
  const form = document.createElement('form');
  form.className = 'stack-form';

  let fileText = preloadedJson ?? '';

  const fileLabel = document.createElement('label');
  fileLabel.className = 'field';
  const fileSpan = document.createElement('span');
  fileSpan.textContent = t(locale, 'unlockRestoreBtn');
  const fileInput = document.createElement('input');
  fileInput.type = 'file';
  fileInput.accept = 'application/json,.json';
  fileInput.required = !preloadedJson;
  if (!preloadedJson) {
    fileLabel.append(fileSpan, fileInput);
  }

  const passLabel = document.createElement('label');
  passLabel.className = 'field';
  const passSpan = document.createElement('span');
  passSpan.textContent = t(locale, 'restoreVaultPasswordLabel');
  const passInput = document.createElement('input');
  passInput.type = 'password';
  passInput.autocomplete = 'current-password';
  passLabel.append(passSpan, passInput);

  const errorEl = document.createElement('p');
  errorEl.className = 'form-error';
  errorEl.hidden = true;

  const row = document.createElement('div');
  row.className = 'btn-row';
  const submitBtn = document.createElement('button');
  submitBtn.type = 'submit';
  submitBtn.className = 'btn btn-primary flex-1';
  submitBtn.textContent = t(locale, 'restoreVaultSubmit');
  const cancelBtn = document.createElement('button');
  cancelBtn.type = 'button';
  cancelBtn.className = 'btn btn-secondary';
  cancelBtn.textContent = t(locale, 'btnCancel');
  cancelBtn.addEventListener('click', closeModal);
  row.append(submitBtn, cancelBtn);

  if (!preloadedJson) form.append(fileLabel);
  form.append(passLabel, errorEl, row);

  fileInput.addEventListener('change', async () => {
    const file = fileInput.files?.[0];
    if (!file) return;
    if (file.size > 10_000_000) {
      errorEl.textContent = t(locale, 'msgBackupWrongPassError');
      errorEl.hidden = false;
      return;
    }
    fileText = await file.text();
    errorEl.hidden = true;
  });

  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    if (!fileText) return;
    try {
      await onRestore(fileText, passInput.value);
      closeModal();
    } catch {
      errorEl.textContent = t(locale, 'msgBackupWrongPassError');
      errorEl.hidden = false;
    }
  });

  openModal(t(locale, 'restoreVaultTitle'), form);
  (preloadedJson ? passInput : fileInput).focus();
}
