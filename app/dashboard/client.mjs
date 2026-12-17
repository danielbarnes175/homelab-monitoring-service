const NOTICE_DURATION_MS = 6000;
const notice = document.querySelector('#notice');
let timer;
function notify(text) {
  clearTimeout(timer);
  notice.textContent = text;
  timer = setTimeout(() => (notice.textContent = ''), NOTICE_DURATION_MS);
}

let pending;
async function update(url, trigger) {
  pending?.abort();
  const controller = (pending = new AbortController());
  try {
    const response = await fetch(url, { signal: controller.signal });
    if (!response.ok) throw Error();
    const next = new DOMParser().parseFromString(await response.text(), 'text/html');
    if (pending !== controller) return;
    const key =
      trigger?.dataset.metric ??
      document.querySelector('[data-metric][aria-expanded="true"]')?.dataset.metric;
    const selector = key ? '[data-metric="' + CSS.escape(key) + '"]' : '#events';
    const before = document.querySelector(selector)?.getBoundingClientRect().top;
    for (const id of ['network', 'ssh']) {
      const old = document.getElementById(id);
      const replacement = next.getElementById(id);
      const open = old.querySelector(':scope > details')?.open;
      const details = replacement.querySelector(':scope > details');
      if (details && open) details.open = true;
      old.replaceWith(replacement);
    }
    for (const sel of [
      '.heading nav',
      '#events input[name="rank"]',
      '#events nav',
      '#events form a',
    ]) {
      const replacement = next.querySelector(sel);
      if (replacement) document.querySelector(sel)?.replaceWith(replacement);
    }
    history.replaceState(null, '', url);
    const after = document.querySelector(selector);
    if (after && before !== undefined) {
      after.focus({ preventScroll: true });
      window.scrollBy(0, after.getBoundingClientRect().top - before);
    }
  } catch (err) {
    if (err.name !== 'AbortError') notify('Could not load details. Try again.');
  }
}

document.addEventListener('click', (event) => {
  const link = event.target.closest('a[data-metric], .breakdown a');
  if (
    !link ||
    event.button !== 0 ||
    event.metaKey ||
    event.ctrlKey ||
    event.shiftKey ||
    event.altKey
  )
    return;
  event.preventDefault();
  update(link.href, link);
});

const dialog = document.querySelector('#confirm-clear');
const confirmDelete = document.querySelector('#confirm-delete');
const cancel = document.querySelector('#cancel-clear');
const error = dialog.querySelector('[role="alert"]');
document.addEventListener('click', (event) => {
  if (event.target.closest('#clear-events')) {
    error.textContent = '';
    dialog.showModal();
  }
});
cancel.onclick = () => dialog.close();
dialog.oncancel = (event) => {
  if (confirmDelete.disabled) event.preventDefault();
};
confirmDelete.onclick = async () => {
  if (confirmDelete.disabled) return;
  confirmDelete.disabled = cancel.disabled = true;
  error.textContent = '';
  let cleared = false;
  try {
    pending?.abort();
    const result = await fetch('/events/clear', {
      method: 'POST',
      headers: { 'X-Clear-Events': 'confirm' },
    });
    if (!result.ok) {
      error.textContent =
        result.status === 409
          ? 'Discord delivery in progress. Try again shortly.'
          : 'Could not clear events. Check the monitor.';
      return;
    }
    cleared = true;
    const { deleted } = await result.json();
    const url = new URL(location.href);
    url.searchParams.delete('page');
    url.hash = '';
    const response = await fetch(url);
    if (!response.ok) throw Error();
    const next = new DOMParser().parseFromString(await response.text(), 'text/html');
    for (const sel of ['.heading nav', '.activity', '#events']) {
      document.querySelector(sel).replaceWith(next.querySelector(sel));
    }
    history.replaceState(null, '', url);
    dialog.close();
    document.querySelector('#clear-events').focus({ preventScroll: true });
    notify('Cleared ' + deleted + (deleted === 1 ? ' event.' : ' events.'));
  } catch {
    if (cleared) {
      dialog.close();
      notify('Events cleared. Refresh to update the report.');
    } else error.textContent = 'Could not verify the result. Refresh the report.';
  } finally {
    confirmDelete.disabled = cancel.disabled = false;
  }
};
