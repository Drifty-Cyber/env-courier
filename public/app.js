'use strict';
(() => {
  // ---------- token & api ----------
  const m = /token=([\w-]+)/.exec(location.hash);
  if (m) {
    sessionStorage.setItem('ec-token', m[1]);
    history.replaceState(null, '', location.pathname);
  }
  const TOKEN = sessionStorage.getItem('ec-token') || '';

  class ApiError extends Error {
    constructor(status, body) {
      super((body && body.error) || `Request failed (${status})`);
      this.status = status;
      this.body = body || {};
    }
  }

  async function api(method, path, body, opts = {}) {
    const headers = { 'X-Courier-Token': TOKEN };
    let payload;
    if (opts.raw) {
      headers['Content-Type'] = 'application/octet-stream';
      payload = opts.raw;
    } else if (body !== undefined || method === 'POST') {
      headers['Content-Type'] = 'application/json';
      payload = JSON.stringify(body || {});
    }
    const res = await fetch(path, { method, headers, body: payload, cache: 'no-store' });
    if (opts.blob && res.ok) return { blob: await res.blob(), name: /filename="([^"]+)"/.exec(res.headers.get('content-disposition') || '')?.[1] };
    let data = null;
    try { data = await res.json(); } catch { /* none */ }
    if (res.status === 423) { state.unlocked = false; render(); }
    if (!res.ok) throw new ApiError(res.status, data);
    return data;
  }

  // ---------- tiny DOM helper (text only, never innerHTML) ----------
  function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === false || v == null) continue;
      if (k === 'class') el.className = v;
      else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
      else if (k === 'value') el.value = v;
      else el.setAttribute(k, v === true ? '' : v);
    }
    for (const kid of kids.flat()) if (kid != null && kid !== false) el.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
    return el;
  }

  const state = {
    token: TOKEN, projectsRoot: '', scan: null, picks: new Set(), plan: null, projResult: null, initialized: null, unlocked: false, folder: '',
    items: [], errors: [], search: '', selected: null, view: 'detail', // detail | form | transfer
    editing: null, revealed: null, transferResult: null, lastBundle: null,
  };
  const root = document.getElementById('root');
  const topRight = document.getElementById('topRight');
  const toastEl = document.getElementById('toast');
  let toastTimer;

  function toast(msg) {
    toastEl.textContent = msg;
    toastEl.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { toastEl.hidden = true; }, 3500);
  }

  const b64 = (bytes) => {
    let s = '';
    for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    return btoa(s);
  };
  const fmtDate = (iso) => new Date(iso).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
  const save = (blob, name) => {
    const a = h('a', { href: URL.createObjectURL(blob), download: name });
    document.body.append(a);
    a.click();
    a.remove();
  };

  // ---------- data ----------
  async function refresh() {
    const st = await api('GET', '/api/status');
    state.initialized = st.initialized;
    state.unlocked = st.unlocked;
    state.folder = st.folder;
    state.projectsRoot = st.projectsRoot || '';
    if (st.unlocked) {
      const l = await api('GET', '/api/entries');
      state.items = l.items;
      state.errors = l.errors;
      if (state.selected && !state.items.some((i) => i.id === state.selected)) state.selected = null;
    } else {
      state.items = [];
      state.revealed = null;
    }
  }

  // ---------- unlock / create ----------
  function viewUnlock() {
    const creating = !state.initialized;
    const pass = h('input', { type: 'password', id: 'pass', autocomplete: creating ? 'new-password' : 'current-password' });
    const pass2 = h('input', { type: 'password', id: 'pass2', autocomplete: 'new-password' });
    const msg = h('div');
    const submit = async (e) => {
      e.preventDefault();
      msg.replaceChildren();
      try {
        if (creating) {
          if (pass.value !== pass2.value) throw new Error('The two passphrases do not match');
          await api('POST', '/api/create', { passphrase: pass.value });
        } else {
          await api('POST', '/api/unlock', { passphrase: pass.value });
        }
        pass.value = ''; pass2.value = '';
        await refresh();
        render();
      } catch (err) {
        let t = err.message;
        if (err.body && typeof err.body.attemptsLeft === 'number') t += ` (${err.body.attemptsLeft} tries left before a lockout)`;
        msg.replaceChildren(h('div', { class: 'notice err' }, t));
      }
    };
    return h('div', { class: 'card center' },
      h('h1', {}, creating ? 'Create your passphrase' : 'Unlock'),
      h('p', { class: 'muted' }, creating
        ? 'This passphrase encrypts every env file, its name and its project. Use the same one on both laptops.'
        : 'Enter your passphrase to open the vault.'),
      h('form', { onsubmit: submit },
        h('label', { for: 'pass' }, 'Passphrase'), pass,
        creating && h('label', { for: 'pass2' }, 'Repeat passphrase'),
        creating && pass2,
        creating && h('div', { class: 'notice warn' },
          h('b', {}, 'There is no recovery. '),
          'If you forget this passphrase your data cannot be opened, by anyone, ever. Use at least 12 characters (a few random words works well) and keep it in your password manager.'),
        msg,
        h('div', { class: 'row end', }, h('button', { class: 'btn primary', type: 'submit' }, creating ? 'Create vault' : 'Unlock'))),
    );
  }

  // ---------- list ----------
  function matches(it, q) {
    if (!q) return true;
    q = q.toLowerCase();
    return [it.name, it.project, it.filename, ...it.vars].some((s) => s.toLowerCase().includes(q));
  }

  function viewSide() {
    const search = h('input', { type: 'text', placeholder: 'Search name, project, variable', value: state.search, 'aria-label': 'Search' });
    const listBox = h('div');
    const paint = () => {
      listBox.replaceChildren();
      const shown = state.items.filter((i) => matches(i, state.search));
      if (!shown.length) {
        listBox.append(h('div', { class: 'empty' }, state.items.length ? 'No matches.' : 'No env files yet. Add your first one.'));
        return;
      }
      let proj = null;
      for (const it of shown) {
        if (it.project !== proj) { proj = it.project; listBox.append(h('div', { class: 'group-title' }, proj)); }
        listBox.append(h('button', {
          class: `item${state.selected === it.id && state.view === 'detail' ? ' active' : ''}`, type: 'button',
          onclick: () => { state.selected = it.id; state.view = 'detail'; state.revealed = null; render(); },
        }, h('div', { class: 'n' }, it.name), h('div', { class: 's' }, `${it.filename} · ${it.vars.length} vars`)));
      }
    };
    search.addEventListener('input', () => { state.search = search.value; paint(); });
    paint();
    return h('aside', { class: 'card side' },
      h('div', { class: 'row' },
        h('div', { class: 'grow' }, search),
        h('button', { class: 'btn primary', type: 'button', onclick: () => { state.view = 'form'; state.editing = null; render(); } }, 'Add')),
      state.errors.length > 0 && h('div', { class: 'notice warn' }, `${state.errors.length} file(s) in the vault could not be read.`),
      listBox);
  }

  // ---------- detail ----------
  function parseEnv(text) {
    const rows = [];
    for (const line of text.split(/\r?\n/)) {
      const mm = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=(.*)$/.exec(line);
      if (mm) rows.push([mm[1], mm[2]]);
    }
    return rows;
  }

  let hideTimer;
  function viewDetail() {
    const it = state.items.find((i) => i.id === state.selected);
    if (!it) return h('div', { class: 'card empty' }, h('h2', {}, 'Select an env file'), h('p', {}, 'Or add a new one with the Add button.'));

    const body = h('div');
    const rows = state.revealed && state.revealed.id === it.id ? parseEnv(state.revealed.text) : null;
    const table = h('table', { class: 'vars' }, it.vars.map((name) => {
      const found = rows && rows.find((r) => r[0] === name);
      return h('tr', {}, h('td', {}, name), h('td', {}, found ? found[1] : h('span', { class: 'mask' }, '••••••••')));
    }));
    const reveal = h('button', { class: 'btn', type: 'button', onclick: async () => {
      if (rows) { state.revealed = null; render(); return; }
      try {
        const { blob } = await api('GET', `/api/entries/${it.id}/content`, undefined, { blob: true });
        state.revealed = { id: it.id, text: await blob.text() };
        clearTimeout(hideTimer);
        hideTimer = setTimeout(() => { state.revealed = null; render(); }, 30000);
        render();
      } catch (e) { toast(e.message); }
    } }, rows ? 'Hide values' : 'Reveal values (30 s)');

    const dirInput = h('input', { type: 'text', placeholder: 'C:\\Users\\you\\Desktop\\my-project', 'aria-label': 'Project folder' });
    const restoreOut = h('div');
    const doRestore = async (overwrite) => {
      restoreOut.replaceChildren();
      try {
        const r = await api('POST', `/api/entries/${it.id}/restore`, { dir: dirInput.value.trim(), overwrite });
        const msg = { written: 'File written.', replaced: 'File replaced (the old one is kept, encrypted, in history).', identical: 'Already identical, nothing to do.' }[r.status];
        restoreOut.append(h('div', { class: 'notice ok' }, `${msg} ${r.path}`));
      } catch (e) {
        if (e.status === 409 && e.body.code === 'NEEDS_CONFIRM') {
          restoreOut.append(h('div', { class: 'notice warn' },
            h('b', {}, 'A different file already exists there.'), diffView(e.body.diff, 'Replacing it would'),
            h('div', { class: 'row', }, h('button', { class: 'btn small', type: 'button', onclick: () => doRestore(true) }, 'Overwrite it'))));
        } else restoreOut.append(h('div', { class: 'notice err' }, e.message));
      }
    };

    let armed = false;
    const del = h('button', { class: 'btn danger', type: 'button', onclick: async () => {
      if (!armed) { armed = true; del.textContent = 'Click again to delete'; del.classList.add('armed'); setTimeout(() => { armed = false; del.textContent = 'Delete'; del.classList.remove('armed'); }, 4000); return; }
      try { await api('DELETE', `/api/entries/${it.id}`); state.selected = null; await refresh(); render(); toast('Deleted (kept encrypted in history)'); } catch (e) { toast(e.message); }
    } }, 'Delete');

    body.append(
      h('h2', {}, it.name),
      h('div', { class: 'muted' }, `${it.project} · saved as `, h('code', {}, it.filename), ` · updated ${fmtDate(it.updatedAt)} · ${it.size} bytes`),
      h('h3', {}, `Variables (${it.vars.length})`),
      it.vars.length ? table : h('p', { class: 'muted' }, 'No KEY=value lines found.'),
      h('div', { class: 'actions' },
        reveal,
        h('button', { class: 'btn', type: 'button', onclick: async () => {
          try { const r = await api('GET', `/api/entries/${it.id}/content`, undefined, { blob: true }); save(r.blob, it.filename); } catch (e) { toast(e.message); }
        } }, 'Download'),
        h('button', { class: 'btn', type: 'button', onclick: () => { state.view = 'form'; state.editing = it; render(); } }, 'Edit'),
        del),
      h('h3', {}, 'Put it back in a project'),
      h('div', { class: 'row' }, h('div', { class: 'grow' }, dirInput), h('button', { class: 'btn', type: 'button', onclick: () => doRestore(false) }, 'Restore here')),
      h('p', { class: 'muted small' }, 'Writes the file into that folder. If a different file is already there, you will see which variable names differ and be asked first.'),
      restoreOut);
    return h('div', { class: 'card' }, body);
  }

  function diffView(d, lead) {
    const part = (label, arr) => arr.length ? h('div', {}, h('b', {}, `${label}: `), arr.map((n) => h('code', {}, n)).flatMap((c) => [c, ' '])) : null;
    return h('div', { class: 'diff' }, lead && h('div', { class: 'muted' }, `${lead} change variable names only (values are never shown):`),
      part('added', d.added), part('removed', d.removed), part('different value', d.changed),
      !d.added.length && !d.removed.length && !d.changed.length && h('div', {}, 'Only the name, project or file name differs.'));
  }

  // ---------- add / edit form ----------
  function viewForm() {
    const ed = state.editing;
    const name = h('input', { type: 'text', value: ed ? ed.name : '', maxlength: 100, placeholder: 'e.g. Production' });
    const project = h('input', { type: 'text', value: ed ? ed.project : '', maxlength: 100, list: 'projects', placeholder: 'e.g. shop-api' });
    const filename = h('input', { type: 'text', value: ed ? ed.filename : '.env', maxlength: 100 });
    const projects = h('datalist', { id: 'projects' }, [...new Set(state.items.map((i) => i.project))].map((p) => h('option', { value: p })));
    const paste = h('textarea', { placeholder: ed ? 'Leave empty to keep the current content' : 'Paste the contents here, or choose a file above', spellcheck: 'false', autocomplete: 'off' });
    const fileNote = h('div', { class: 'muted small' });
    const out = h('div');
    let picked = null;
    const file = h('input', { type: 'file', 'aria-label': 'Choose env file' });
    file.addEventListener('change', async () => {
      const f = file.files[0];
      if (!f) return;
      if (f.size > 1024 * 1024) { out.replaceChildren(h('div', { class: 'notice err' }, 'That file is larger than 1 MiB.')); file.value = ''; return; }
      picked = new Uint8Array(await f.arrayBuffer());
      fileNote.textContent = `Loaded ${f.name} (${picked.length} bytes). Contents stay hidden.`;
      if (!ed && (!filename.value || filename.value === '.env') && /^[A-Za-z0-9._-]+$/.test(f.name)) filename.value = f.name;
      paste.value = '';
    });
    const submit = async (e) => {
      e.preventDefault();
      out.replaceChildren();
      const body = { name: name.value, project: project.value, filename: filename.value };
      const bytes = picked || (paste.value ? new TextEncoder().encode(paste.value) : null);
      if (bytes) body.contentB64 = b64(bytes);
      try {
        const r = ed ? await api('PUT', `/api/entries/${ed.id}`, body) : await api('POST', '/api/entries', body);
        await refresh();
        state.selected = r.id; state.view = 'detail'; state.editing = null; state.revealed = null;
        render(); toast('Saved');
      } catch (err) { out.replaceChildren(h('div', { class: 'notice err' }, err.message)); }
    };
    return h('div', { class: 'card' },
      h('h2', {}, ed ? 'Edit env file' : 'Add an env file'),
      h('form', { onsubmit: submit },
        h('div', { class: 'grid2' }, h('div', {}, h('label', {}, 'Name'), name), h('div', {}, h('label', {}, 'Project'), project, projects)),
        h('label', {}, 'Saved as (file name)'), filename,
        h('label', {}, ed ? 'Replace content (optional)' : 'Content'), file, fileNote, h('div', { class: 'small muted', }, 'or paste:'), paste,
        out,
        h('div', { class: 'row end', }, h('button', { class: 'btn', type: 'button', onclick: () => { state.view = 'detail'; state.editing = null; render(); } }, 'Cancel'), h('button', { class: 'btn primary', type: 'submit' }, 'Save'))));
  }

  // ---------- transfer ----------
  function resultList(res, kind) {
    const lines = [];
    const push = (tag, cls, arr, text) => { for (const x of arr || []) lines.push(h('div', { class: 'result' }, h('span', { class: `tag ${cls}` }, tag), h('b', {}, x.name || x.id), x.project ? h('span', { class: 'muted' }, ` · ${x.project}`) : null, text && h('span', { class: 'muted' }, ` ${text}`))); };
    if (kind === 'push') { push('sent', 'ok', res.sent); push('replaced', 'ok', res.replaced); push('same', 'mute', res.unchanged); }
    else { push('added', 'ok', res.added); push('replaced', 'ok', res.replaced); push('same', 'mute', res.unchanged); }
    for (const c of res.conflicts || []) {
      const newer = kind === 'push' ? (c.localIsNewer ? 'Your copy is newer.' : 'The folder copy is newer.') : (c.incomingIsNewer ? 'Incoming is newer.' : 'Your copy is newer.');
      lines.push(h('div', { class: 'result' }, h('span', { class: 'tag warn' }, 'differs'), h('b', {}, c.name), h('span', { class: 'muted' }, ` · ${c.project} · ${newer}`),
        diffView(c.diff, null),
        h('div', { class: 'row', }, h('button', { class: 'btn small', type: 'button', onclick: () => (kind === 'push' ? doPush([c.id]) : kind === 'pull' ? doPull([c.id]) : doImport([c.id])) }, kind === 'push' ? 'Overwrite the folder copy' : 'Take incoming (keeps mine in history)'))));
    }
    for (const e of res.errors || []) lines.push(h('div', { class: 'result' }, h('span', { class: 'tag err' }, 'error'), e.name ? h('b', {}, `${e.name} `) : null, h('span', { class: 'muted' }, e.reason)));
    if (!lines.length) lines.push(h('div', { class: 'muted' }, 'Nothing to do.'));
    return h('div', {}, lines);
  }

  async function runTransfer(kind, fn) {
    state.transferResult = null;
    try { state.transferResult = { kind, data: await fn() }; await refresh(); }
    catch (e) { state.transferResult = { kind: 'error', message: e.message }; }
    render();
  }
  const doPush = (overwrite = []) => runTransfer('push', () => api('POST', '/api/transfer/push', { overwrite }));
  const doPull = (take = []) => runTransfer('pull', () => api('POST', '/api/transfer/pull', { take }));
  const doImport = (take = []) => runTransfer('import', () => api('POST', `/api/import?take=${take.join(',')}`, undefined, { raw: state.lastBundle }));

  function viewTransfer() {
    const folder = h('input', { type: 'text', value: state.folder, placeholder: 'C:\\Users\\you\\Google Drive\\env-courier', 'aria-label': 'Transfer folder' });
    const saveFolder = async () => {
      try { const r = await api('PUT', '/api/folder', { path: folder.value.trim() }); state.folder = r.folder; toast('Folder saved'); render(); } catch (e) { toast(e.message); }
    };
    const importFile = h('input', { type: 'file', accept: '.ecx', 'aria-label': 'Choose export file' });
    importFile.addEventListener('change', async () => {
      const f = importFile.files[0];
      if (!f) return;
      state.lastBundle = new Uint8Array(await f.arrayBuffer());
      doImport([]);
    });
    const tr = state.transferResult;
    const resultBox = tr && (tr.kind === 'error'
      ? h('div', { class: 'notice err' }, tr.message)
      : h('div', {}, h('h3', {}, 'Result'), resultList(tr.data, tr.kind)));
    return h('div', { class: 'card' },
      h('h2', {}, 'Transfer between laptops'),
      h('p', { class: 'muted' }, 'Everything is encrypted before it leaves this app. The folder or file only ever holds encrypted data. Nothing is overwritten without your say-so.'),
      h('h3', {}, 'Option 1: a synced folder'),
      h('p', { class: 'muted small' }, 'Pick a folder that Google Drive, OneDrive or a USB stick syncs. On the other laptop pick the same synced folder (the path may differ there).'),
      h('div', { class: 'row' }, h('div', { class: 'grow' }, folder), h('button', { class: 'btn', type: 'button', onclick: saveFolder }, 'Save folder')),
      h('div', { class: 'actions' },
        h('button', { class: 'btn primary', type: 'button', disabled: !state.folder, onclick: () => doPush([]) }, 'Send to folder'),
        h('button', { class: 'btn', type: 'button', disabled: !state.folder, onclick: () => doPull([]) }, 'Receive from folder')),
      h('h3', {}, 'Option 2: one export file'),
      h('div', { class: 'row' },
        h('button', { class: 'btn', type: 'button', onclick: async () => {
          try { const r = await api('POST', '/api/export', {}, { blob: true }); save(r.blob, r.name || 'env-courier.ecx'); toast('Export file saved to your downloads'); } catch (e) { toast(e.message); }
        } }, 'Export everything'),
        h('span', { class: 'muted small' }, 'or import one:'), importFile),
      resultBox);
  }


  // ---------- projects: scan this laptop, restore onto this laptop ----------
  function viewProjects() {
    const root = h('input', { type: 'text', value: state.projectsRoot, placeholder: 'C:\\Users\\you\\Desktop', 'aria-label': 'Projects folder' });
    const saveRoot = async () => {
      try { const r = await api('PUT', '/api/projects-root', { path: root.value.trim() }); state.projectsRoot = r.projectsRoot; state.scan = null; state.plan = null; toast('Folder saved'); render(); } catch (e) { toast(e.message); }
    };
    const fail = (e) => { state.projResult = { error: e.message }; render(); };

    const doScan = async () => {
      try {
        state.scan = await api('POST', '/api/scan', { root: state.projectsRoot });
        state.picks = new Set(state.scan.items.filter((i) => i.status === 'new').map((i) => i.rel));
        state.projResult = null; render();
      } catch (e) { fail(e); }
    };
    const doImportScan = async () => {
      try {
        const r = await api('POST', '/api/scan/import', { root: state.projectsRoot, files: [...state.picks] });
        await refresh();
        state.projResult = { ok: `Imported: ${r.added.length} new, ${r.updated.length} updated, ${r.unchanged.length} unchanged.` };
        await doScan();
      } catch (e) { fail(e); }
    };
    const scanTable = state.scan && (state.scan.items.length === 0
      ? h('p', { class: 'muted' }, 'No .env files found there. Template files (.env.example) and folders like node_modules are skipped.')
      : h('div', {},
        state.scan.truncated && h('div', { class: 'notice warn' }, 'Showing the first 500 files only.'),
        state.scan.items.map((i) => h('label', { class: 'result' },
          h('input', { type: 'checkbox', checked: state.picks.has(i.rel) ? true : undefined, disabled: i.status === 'same' ? true : undefined, onchange: (ev) => { if (ev.target.checked) state.picks.add(i.rel); else state.picks.delete(i.rel); } }),
          ' ', h('span', { class: `tag ${i.status === 'new' ? 'ok' : i.status === 'same' ? 'mute' : 'warn'}` }, i.status === 'differs' ? 'changed' : i.status),
          h('b', {}, i.project), h('span', { class: 'muted' }, ` · ${i.rel} · ${i.vars.length} vars`))),
        h('div', { class: 'actions' }, h('button', { class: 'btn primary', type: 'button', onclick: doImportScan }, 'Import selected'))));

    const doPlan = async (apply, overwrite = []) => {
      try {
        state.plan = await api('POST', '/api/restore-all', { root: state.projectsRoot, apply, overwrite });
        state.projResult = apply ? { ok: 'Done. Differing files were left alone unless you confirmed them.' } : null;
        render();
      } catch (e) { fail(e); }
    };
    const tags = { 'will-write': ['ok', 'will create'], written: ['ok', 'created'], identical: ['mute', 'identical'], replaced: ['ok', 'replaced'], differs: ['warn', 'differs'], 'missing-folder': ['mute', 'folder not found'], error: ['err', 'error'] };
    const planList = state.plan && (state.plan.items.length === 0
      ? h('p', { class: 'muted' }, 'None of your entries know which project folder they belong to. Entries imported with Scan do.')
      : h('div', {},
        state.plan.items.map((i) => {
          const [cls, label] = tags[i.status] || ['mute', i.status];
          return h('div', { class: 'result' }, h('span', { class: `tag ${cls}` }, label), h('b', {}, `${i.where}/${i.filename}`), h('span', { class: 'muted' }, ` · ${i.project}`),
            i.reason && h('span', { class: 'muted' }, ` ${i.reason}`),
            i.status === 'differs' && h('div', {}, diffView(i.diff, 'Replacing it would'),
              h('div', { class: 'row' }, h('button', { class: 'btn small', type: 'button', onclick: () => doPlan(true, [i.id]) }, 'Overwrite this file (old one kept encrypted)'))));
        }),
        !state.plan.apply && h('div', { class: 'actions' }, h('button', { class: 'btn primary', type: 'button', onclick: () => doPlan(true) }, 'Create the missing files'))));

    const res = state.projResult && (state.projResult.error ? h('div', { class: 'notice err' }, state.projResult.error) : h('div', { class: 'notice ok' }, state.projResult.ok));
    const need = !state.projectsRoot;
    return h('div', { class: 'card' },
      h('h2', {}, 'Projects folder'),
      h('p', { class: 'muted' }, 'The folder that holds your project folders (for example your Desktop). The project name is guessed from the git remote, else the folder name.'),
      h('div', { class: 'row' }, h('div', { class: 'grow' }, root), h('button', { class: 'btn', type: 'button', onclick: saveRoot }, 'Save folder')),
      res,
      h('h3', {}, 'Import from this laptop'),
      h('p', { class: 'muted small' }, 'Finds .env files in your projects and adds them in one go. Only variable names are shown here; nothing is changed in your projects.'),
      h('div', { class: 'row' }, h('button', { class: 'btn', type: 'button', disabled: need ? true : undefined, onclick: doScan }, 'Scan for env files')),
      scanTable,
      h('h3', {}, 'Restore onto this laptop'),
      h('p', { class: 'muted small' }, 'Puts each saved file back in its project folder under the folder above. Preview first; files that already exist and differ are never replaced without your click.'),
      h('div', { class: 'row' }, h('button', { class: 'btn', type: 'button', disabled: need ? true : undefined, onclick: () => doPlan(false) }, 'Preview restore')),
      planList);
  }

  // ---------- shell ----------
  function render() {
    topRight.hidden = !state.unlocked;
    if (state.initialized === null) { root.replaceChildren(h('div', { class: 'card center' }, 'Loading...')); return; }
    if (!TOKEN) {
      root.replaceChildren(h('div', { class: 'card center' }, h('h1', {}, 'Open the app from its link'), h('p', { class: 'muted' }, 'This page needs the one-time link printed in the terminal where you started env-courier (it ends with #token=...).')));
      topRight.hidden = true; return;
    }
    if (!state.unlocked) { root.replaceChildren(viewUnlock()); document.getElementById('pass')?.focus(); return; }
    const main = state.view === 'form' ? viewForm() : state.view === 'transfer' ? viewTransfer() : state.view === 'projects' ? viewProjects() : viewDetail();
    root.replaceChildren(h('div', { class: 'layout' }, viewSide(), main));
  }

  document.getElementById('btnLock').addEventListener('click', async () => {
    try { await api('POST', '/api/lock', {}); } catch { /* ignore */ }
    state.unlocked = false; state.items = []; state.revealed = null; render();
  });
  document.getElementById('btnProjects').addEventListener('click', () => { state.view = 'projects'; state.selected = null; render(); });
  document.getElementById('btnTransfer').addEventListener('click', () => { state.view = 'transfer'; state.selected = null; render(); });

  // The vault auto-locks when idle; poll status (does not count as activity).
  setInterval(async () => {
    if (!TOKEN || !state.unlocked) return;
    try { const st = await api('GET', '/api/status'); if (!st.unlocked) { state.unlocked = false; state.items = []; state.revealed = null; render(); toast('Locked after inactivity'); } } catch { /* ignore */ }
  }, 10000);

  (async () => {
    if (TOKEN) { try { await refresh(); } catch { state.initialized = false; } } else state.initialized = false;
    render();
  })();
})();
