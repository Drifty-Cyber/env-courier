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

  // ---------- inline SVG icons (no network, no innerHTML) ----------
  const NS = 'http://www.w3.org/2000/svg';
  const ICONS = {
    lock: ['rect:5,11,14,9,2', 'M8 11V8a4 4 0 0 1 8 0v3'],
    plus: ['M12 5v14M5 12h14'],
    search: ['circle:11,11,6', 'M20 20l-4-4'],
    folder: ['M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z'],
    file: ['M7 3h7l5 5v11a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2z', 'M14 3v5h5'],
    download: ['M12 4v11M7.5 11 12 15.5 16.5 11', 'M5 19h14'],
    upload: ['M12 15V4M7.5 8 12 3.5 16.5 8', 'M5 19h14'],
    eye: ['M2 12s3.5-6 10-6 10 6 10 6-3.5 6-10 6S2 12 2 12z', 'circle:12,12,2.5'],
    eyeoff: ['M3 3l18 18', 'M10.6 6.2A9.8 9.8 0 0 1 12 6c6.5 0 10 6 10 6a17 17 0 0 1-3.2 3.9', 'M6.3 7.8C3.6 9.5 2 12 2 12s3.5 6 10 6c1.5 0 2.8-.3 4-.8'],
    trash: ['M4 7h16', 'M9 7V4h6v3', 'M6 7l1 13h10l1-13'],
    edit: ['M4 20h4L19 9l-4-4L4 16z', 'M13.5 6.5l4 4'],
    swap: ['M7 7h13M16 3l4 4-4 4', 'M17 17H4M8 13l-4 4 4 4'],
    layers: ['M12 3l9 5-9 5-9-5z', 'M3 13l9 5 9-5'],
    vault: ['M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z', 'M9 12l2 2 4-4'],
    check: ['M5 12.5l4.5 4.5L19 7.5'],
    alert: ['M12 4l9 16H3z', 'M12 10v4M12 17.5v.01'],
    info: ['circle:12,12,9', 'M12 11v5M12 8v.01'],
    scan: ['M4 8V5a1 1 0 0 1 1-1h3M16 4h3a1 1 0 0 1 1 1v3M20 16v3a1 1 0 0 1-1 1h-3M8 20H5a1 1 0 0 1-1-1v-3', 'M4 12h16'],
    tray: ['M12 4v9M8 9.5l4 4 4-4', 'M4 15v3a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-3'],
    send: ['M21 3L10 14M21 3l-7 18-4-7-7-4z'],
    key: ['circle:8,15,4', 'M11 12l9-9M16 7l3 3'],
    archive: ['rect:3,4,18,5,1', 'M5 9v9a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V9M10 13h4'],
  };
  function icon(name, cls = '') {
    const svg = document.createElementNS(NS, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('class', `ico ${cls}`.trim());
    svg.setAttribute('aria-hidden', 'true');
    for (const part of ICONS[name] || []) {
      let el;
      if (part.startsWith('rect:')) {
        const [x, y, w, hh, r] = part.slice(5).split(',');
        el = document.createElementNS(NS, 'rect');
        for (const [k, v] of Object.entries({ x, y, width: w, height: hh, rx: r })) el.setAttribute(k, v);
      } else if (part.startsWith('circle:')) {
        const [cx, cy, r] = part.slice(7).split(',');
        el = document.createElementNS(NS, 'circle');
        for (const [k, v] of Object.entries({ cx, cy, r })) el.setAttribute(k, v);
      } else {
        el = document.createElementNS(NS, 'path');
        el.setAttribute('d', part);
      }
      svg.append(el);
    }
    return svg;
  }
  const ib = (name, text) => [icon(name), text]; // icon + label for buttons
  function logo(cls) {
    const svg = document.createElementNS(NS, 'svg');
    svg.setAttribute('viewBox', '0 0 32 32');
    svg.setAttribute('class', cls || '');
    svg.setAttribute('aria-hidden', 'true');
    const mk = (tag, attrs) => { const e = document.createElementNS(NS, tag); for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v); svg.append(e); };
    mk('rect', { width: 32, height: 32, rx: 9, fill: '#0d6e66' });
    mk('path', { d: 'M7 11.5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H9a2 2 0 0 1-2-2z', fill: 'none', stroke: '#fff', 'stroke-width': 1.8 });
    mk('path', { d: 'M7.5 11.5 16 18l8.5-6.5', fill: 'none', stroke: '#fff', 'stroke-width': 1.8, 'stroke-linejoin': 'round', 'stroke-linecap': 'round' });
    mk('circle', { cx: 16, cy: 18, r: 2.2, fill: '#9ee6da' });
    return svg;
  }
  const NOTICE_ICON = { warn: 'alert', err: 'alert', ok: 'check' };
  const notice = (cls, ...kids) => h('div', { class: `notice ${cls}` }, icon(NOTICE_ICON[cls] || 'info'), h('div', {}, kids));
  const empty = (ic, title, text, compact) => h('div', { class: `empty${compact ? ' compact' : ''}` }, h('div', { class: 'badge' }, icon(ic, 'lg')), h('h2', {}, title), text && h('p', {}, text));
  const pageHead = (ic, title, sub) => h('div', { class: 'page-head' }, h('div', { class: 'badge' }, icon(ic, 'lg')), h('div', {}, h('h2', {}, title), sub && h('p', {}, sub)));

  const state = {
    token: TOKEN, projectsRoot: '', scan: null, picks: new Set(), mapping: {}, versions: null, trash: null, leftovers: [], plan: null, projResult: null, initialized: null, unlocked: false, folder: '',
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
        msg.replaceChildren(notice('err', t));
      }
    };
    return h('div', { class: 'card center' },
      h('div', { class: 'hero' }, logo('logo-lg')),
      h('h1', {}, creating ? 'Create your passphrase' : 'Welcome back'),
      h('p', { class: 'muted' }, creating
        ? 'This passphrase encrypts every env file, its name and its project. Use the same one on both laptops.'
        : 'Enter your passphrase to open the vault.'),
      h('form', { onsubmit: submit },
        h('label', { for: 'pass' }, 'Passphrase'), pass,
        creating && h('label', { for: 'pass2' }, 'Repeat passphrase'),
        creating && pass2,
        creating && notice('warn', h('b', {}, 'There is no recovery. '),
          'If you forget this passphrase your data cannot be opened, by anyone, ever. Use at least 12 characters (a few random words works well) and keep it in your password manager.'),
        msg,
        h('div', { class: 'row end' }, h('button', { class: 'btn primary', type: 'submit' }, ib(creating ? 'key' : 'lock', creating ? 'Create vault' : 'Unlock')))),
    );
  }

  // ---------- list ----------
  function matches(it, q) {
    if (!q) return true;
    q = q.toLowerCase();
    return [it.name, it.project, it.filename, ...it.vars].some((s) => s.toLowerCase().includes(q));
  }

  function viewSide() {
    const searchInput = h('input', { type: 'text', placeholder: 'Search', value: state.search, 'aria-label': 'Search' });
    const search = searchInput;
    const listBox = h('div');
    const paint = () => {
      listBox.replaceChildren();
      const shown = state.items.filter((i) => matches(i, state.search));
      if (!shown.length) {
        listBox.append(state.items.length ? empty('search', 'No matches', 'Try another name, project or variable.', true) : empty('archive', 'Nothing here yet', 'Add your first env file, or scan a projects folder.', true));
        return;
      }
      let proj = null;
      for (const it of shown) {
        if (it.project !== proj) { proj = it.project; listBox.append(h('div', { class: 'group-title' }, proj)); }
        listBox.append(h('button', {
          class: `item${state.selected === it.id && state.view === 'detail' ? ' active' : ''}`, type: 'button',
          onclick: () => { state.selected = it.id; state.view = 'detail'; state.revealed = null; state.versions = null; render(); },
        }, icon('file'), h('div', { class: 'txt' }, h('div', { class: 'n' }, it.name), h('div', { class: 's' }, `${it.dirName ? `${it.dirName}${it.relPath ? '/' + it.relPath : ''}/` : ''}${it.filename} · ${it.vars.length} ${it.vars.length === 1 ? 'var' : 'vars'}`))));
      }
    };
    search.addEventListener('input', () => { state.search = search.value; paint(); });
    paint();
    return h('aside', { class: 'card side' },
      h('div', { class: 'row', 'data-side': '' },
        h('div', { class: 'search' }, icon('search'), search),
        h('button', { class: 'btn primary', type: 'button', 'aria-label': 'Add an env file', onclick: () => { state.view = 'form'; state.editing = null; render(); } }, ib('plus', 'Add'))),
      state.errors.length > 0 && notice('warn', `${state.errors.length} file(s) in the vault could not be read.`),
      listBox,
      h('hr', { class: 'divider' }),
      h('button', { class: `btn ghost small${state.view === 'trash' ? ' active' : ''}`, type: 'button', onclick: async () => {
        try { state.trash = (await api('GET', '/api/trash')).items; state.leftovers = (await api('GET', '/api/leftovers')).items; state.view = 'trash'; state.selected = null; render(); } catch (e) { toast(e.message); }
      } }, ib('trash', 'Deleted entries')));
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
    if (!it) return h('div', { class: 'card' }, state.items.length
      ? empty('vault', 'Select an env file', 'Pick one from the list to see its variables. Values stay hidden until you reveal them.')
      : empty('vault', 'Your vault is empty', 'Add an env file, or open Projects to scan a folder and import several at once.'));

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
    } }, rows ? ib('eyeoff', 'Hide values') : ib('eye', 'Reveal values (30 s)'));

    const dirInput = h('input', { type: 'text', placeholder: 'C:\\Users\\you\\Desktop\\my-project', 'aria-label': 'Project folder' });
    const restoreOut = h('div');
    const doRestore = async (overwrite) => {
      restoreOut.replaceChildren();
      try {
        const r = await api('POST', `/api/entries/${it.id}/restore`, { dir: dirInput.value.trim(), overwrite });
        const msg = { written: 'File written.', replaced: 'File replaced (the old one is kept, encrypted, in history).', identical: 'Already identical, nothing to do.' }[r.status];
        restoreOut.append(notice('ok', `${msg} ${r.path}`));
      } catch (e) {
        if (e.status === 409 && e.body.code === 'NEEDS_CONFIRM') {
          restoreOut.append(notice('warn', h('b', {}, 'A different file already exists there.'), diffView(e.body.diff, 'Replacing it would'),
            h('div', { class: 'row', }, h('button', { class: 'btn small', type: 'button', onclick: () => doRestore(true) }, 'Overwrite it (old file kept encrypted)'))));
        } else restoreOut.append(notice('err', e.message));
      }
    };

    let armed = false;
    const delLabel = () => del.replaceChildren(...ib('trash', 'Delete'));
    const del = h('button', { class: 'btn danger', type: 'button', onclick: async () => {
      if (!armed) { armed = true; del.textContent = 'Click again to delete'; del.classList.add('armed'); setTimeout(() => { armed = false; delLabel(); del.classList.remove('armed'); }, 4000); return; }
      try { await api('DELETE', `/api/entries/${it.id}`); state.selected = null; await refresh(); render(); toast('Deleted (kept encrypted in history)'); } catch (e) { toast(e.message); }
    } }, ib('trash', 'Delete'));

    body.append(
      h('div', { class: 'detail-head' }, h('div', {},
        h('h2', {}, it.name),
        h('div', { class: 'chips' },
          h('span', { class: 'chip' }, icon('folder'), it.project),
          h('span', { class: 'chip' }, icon('file'), it.filename),
          it.dirName && h('span', { class: 'chip' }, icon('layers'), [it.dirName, it.relPath].filter(Boolean).join('/')),
          h('span', { class: 'chip' }, `Updated ${fmtDate(it.updatedAt)}`),
          h('span', { class: 'chip' }, `${it.size} bytes`)))),
      h('h3', {}, `Variables (${it.vars.length})`),
      it.vars.length ? table : h('p', { class: 'muted' }, 'No KEY=value lines found.'),
      h('div', { class: 'actions' },
        reveal,
        h('button', { class: 'btn', type: 'button', onclick: async () => {
          try { const r = await api('GET', `/api/entries/${it.id}/content`, undefined, { blob: true }); save(r.blob, it.filename); } catch (e) { toast(e.message); }
        } }, ib('download', 'Download')),
        h('button', { class: 'btn', type: 'button', onclick: () => { state.view = 'form'; state.editing = it; render(); } }, ib('edit', 'Edit')),
        del),
      h('hr', { class: 'divider' }),
      h('h3', {}, 'Put it back in a project'),
      h('div', { class: 'row' }, h('div', { class: 'grow' }, dirInput), h('button', { class: 'btn', type: 'button', onclick: () => doRestore(false) }, ib('tray', 'Restore here'))),
      h('p', { class: 'muted small' }, 'Writes the file into that folder. If a different file is already there, you will see which variable names differ and be asked first.'),
      restoreOut,
      h('hr', { class: 'divider' }),
      h('h3', {}, 'History'),
      viewVersions(it));
    return h('div', { class: 'card' }, body);
  }


  // ---------- version history of one entry ----------
  const KIND_LABEL = { earlier: 'earlier version', 'replaced-file': 'file replaced on disk' };
  function viewVersions(it) {
    const open = state.versions && state.versions.id === it.id;
    const load = async () => {
      try { state.versions = { id: it.id, items: (await api('GET', `/api/entries/${it.id}/versions`)).items }; render(); } catch (e) { toast(e.message); }
    };
    if (!open) {
      return h('div', {}, h('p', { class: 'muted small' }, 'Every change and every file a restore replaced is kept here, encrypted, so you can go back.'),
        h('button', { class: 'btn', type: 'button', onclick: load }, ib('archive', 'Show earlier versions')));
    }
    const items = state.versions.items;
    if (!items.length) return empty('archive', 'No earlier versions', 'Edits and replaced files will appear here.', true);
    return h('div', {}, items.map((v) => {
      let armed = false;
      const del = h('button', { class: 'btn small danger', type: 'button', onclick: async () => {
        if (!armed) { armed = true; del.textContent = 'Click again to delete for good'; setTimeout(() => { armed = false; del.replaceChildren(...ib('trash', 'Delete')); }, 4000); return; }
        try { await api('DELETE', `/api/entries/${it.id}/versions/${v.vid}`); await load(); toast('Version deleted for good'); } catch (e) { toast(e.message); }
      } }, ib('trash', 'Delete'));
      return h('div', { class: 'result' },
        h('span', { class: `tag ${v.kind === 'earlier' ? 'mute' : 'warn'}` }, KIND_LABEL[v.kind] || v.kind),
        h('b', {}, fmtDate(v.at)), h('span', { class: 'muted' }, `${v.vars.length} vars · ${v.size} bytes`),
        v.sameAsCurrent ? h('span', { class: 'muted small' }, 'same as the current one') : diffView(v.diff, 'Restoring it would'),
        h('div', { class: 'row' },
          h('button', { class: 'btn small', type: 'button', disabled: v.sameAsCurrent ? true : undefined, onclick: async () => {
            try { await api('POST', `/api/entries/${it.id}/versions/${v.vid}/restore`, {}); await refresh(); state.versions = null; state.revealed = null; render(); toast('Version restored (the one it replaced is in history)'); } catch (e) { toast(e.message); }
          } }, ib('tray', 'Restore this version')),
          h('button', { class: 'btn small', type: 'button', onclick: async () => {
            try { const r = await api('GET', `/api/entries/${it.id}/versions/${v.vid}/content`, undefined, { blob: true }); save(r.blob, r.name || it.filename); } catch (e) { toast(e.message); }
          } }, ib('download', 'Download')),
          del));
    }));
  }

  // ---------- deleted entries ----------
  function viewTrash() {
    const items = state.trash || [];
    const reload = async () => { state.trash = (await api('GET', '/api/trash')).items; state.leftovers = (await api('GET', '/api/leftovers')).items; await refresh(); render(); };
    const removes = (w) => (w.versions || w.backups ? `Deleting it for good also removes ${w.versions} earlier version${w.versions === 1 ? '' : 's'}${w.backups ? ` and ${w.backups} replaced-file backup${w.backups === 1 ? '' : 's'}` : ''} of this entry.` : 'No earlier versions are kept for it.');
    return h('div', { class: 'card' },
      pageHead('trash', 'Deleted entries', 'Deleting an entry moves it here, still encrypted. Bring it back, or delete it for good. Deleting also reaches your other laptop the next time you send and receive.'),
      items.length === 0 ? empty('check', 'Nothing deleted', 'Deleted entries will appear here.', true)
        : h('div', {}, items.map((t) => {
          let armed = false;
          const purge = h('button', { class: 'btn small danger', type: 'button', onclick: async () => {
            if (!armed) { armed = true; purge.textContent = t.willRemove.versions || t.willRemove.backups ? `Click again: removes it and ${t.willRemove.versions + t.willRemove.backups} older item${t.willRemove.versions + t.willRemove.backups === 1 ? '' : 's'}` : 'Click again to delete for good'; setTimeout(() => { armed = false; purge.replaceChildren(...ib('trash', 'Delete for good')); }, 4000); return; }
            try { const r = await api('DELETE', `/api/trash/${t.tid}`); await reload(); toast(`Deleted for good${r.removedVersions ? ` (with ${r.removedVersions} earlier version${r.removedVersions === 1 ? '' : 's'})` : ''}`); } catch (e) { toast(e.message); }
          } }, ib('trash', 'Delete for good'));
          return h('div', { class: 'result' },
            h('b', {}, t.name), h('span', { class: 'muted' }, t.project), h('code', {}, [t.dirName, t.relPath, t.filename].filter(Boolean).join('/')),
            h('span', { class: 'muted small' }, `Deleted ${fmtDate(t.deletedAt)} · ${t.vars.length} vars`),
            h('span', { class: 'muted small' }, removes(t.willRemove)),
            h('div', { class: 'row' },
              h('button', { class: 'btn small', type: 'button', disabled: t.idTaken ? true : undefined, onclick: async () => {
                try { const r = await api('POST', `/api/trash/${t.tid}/restore`, {}); await reload(); state.selected = r.id; state.view = 'detail'; render(); toast('Brought back'); } catch (e) { toast(e.message); }
              } }, ib('tray', 'Bring it back')), purge));
        })),
      state.leftovers.length > 0 && h('div', {},
        h('hr', { class: 'divider' }),
        h('h3', {}, 'Left over from earlier deletions'),
        h('p', { class: 'muted small' }, 'Older versions of entries that were deleted for good before this was cleaned up. They are still stored (encrypted) but nothing else shows them. Nothing here is removed unless you remove it.'),
        state.leftovers.map((l) => {
          let armed = false;
          const rm = h('button', { class: 'btn small danger', type: 'button', onclick: async () => {
            if (!armed) { armed = true; rm.textContent = 'Click again to remove them'; setTimeout(() => { armed = false; rm.replaceChildren(...ib('trash', 'Remove these versions')); }, 4000); return; }
            try { const r = await api('DELETE', `/api/leftovers/${l.id}`); await reload(); toast(`Removed ${r.removedVersions} earlier version${r.removedVersions === 1 ? '' : 's'}`); } catch (e) { toast(e.message); }
          } }, ib('trash', 'Remove these versions'));
          return h('div', { class: 'result' }, h('b', {}, l.name), h('span', { class: 'muted' }, l.project), h('code', {}, l.filename),
            h('span', { class: 'muted small' }, `${l.willRemove.versions} earlier version${l.willRemove.versions === 1 ? '' : 's'}${l.willRemove.backups ? ` and ${l.willRemove.backups} replaced-file backup${l.willRemove.backups === 1 ? '' : 's'}` : ''} · newest ${fmtDate(l.newest)} · ${l.vars.length} vars`),
            h('div', { class: 'row' }, rm));
        })));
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
      if (f.size > 1024 * 1024) { out.replaceChildren(notice('err', 'That file is larger than 1 MiB.')); file.value = ''; return; }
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
      } catch (err) { out.replaceChildren(notice('err', err.message)); }
    };
    return h('div', { class: 'card' },
      pageHead(ed ? 'edit' : 'plus', ed ? 'Edit env file' : 'Add an env file', 'Name it, say which project it belongs to, then upload or paste the contents. It is encrypted before it is saved.'),
      h('form', { onsubmit: submit },
        h('div', { class: 'grid2' }, h('div', {}, h('label', {}, 'Name'), name), h('div', {}, h('label', {}, 'Project'), project, projects)),
        h('label', {}, 'Saved as (file name)'), filename,
        h('label', {}, ed ? 'Replace content (optional)' : 'Content'), file, fileNote, h('div', { class: 'small muted' }, 'or paste:'), paste,
        out,
        h('div', { class: 'row end', }, h('button', { class: 'btn', type: 'button', onclick: () => { state.view = 'detail'; state.editing = null; render(); } }, 'Cancel'), h('button', { class: 'btn primary', type: 'submit' }, ib('check', 'Save')))));
  }

  // ---------- transfer ----------
  function resultList(res, kind) {
    const lines = [];
    const push = (tag, cls, arr, text) => { for (const x of arr || []) lines.push(h('div', { class: 'result' }, h('span', { class: `tag ${cls}` }, tag), h('b', {}, x.name || x.id), x.project ? h('span', { class: 'muted' }, x.project) : null, text && h('span', { class: 'muted small' }, text))); };
    if (kind === 'push') {
      push('sent', 'ok', res.sent); push('replaced', 'ok', res.replaced);
      push('deletion sent', 'ok', res.deletionsSent, 'The other laptop will delete it when it receives.');
      push('removed from folder', 'ok', res.removedFromFolder);
      push('same', 'mute', res.unchanged);
      push('waiting', 'warn', res.pendingDelete, 'Deleted on the other laptop. Receive first to delete it here too.');
    } else {
      push('added', 'ok', res.added); push('replaced', 'ok', res.replaced);
      push('deleted here', 'ok', res.deleted, 'Kept under Deleted entries.');
      push('ignored', 'mute', res.ignoredDeleted, 'Already deleted here.');
      push('same', 'mute', res.unchanged);
    }
    const act = (id) => (kind === 'push' ? doPush([id]) : kind === 'pull' ? doPull([id]) : doImport([id]));
    for (const c of res.conflicts || []) {
      const k = c.kind || 'differs';
      let msg; let btn;
      if (k === 'deleted-elsewhere') { msg = 'Deleted on the other laptop, but this copy holds work that laptop did not have (an edit, a rename or a move).'; btn = 'Delete it here too (kept under Deleted)'; }
      else if (k === 'edited-after-delete') {
        if (kind === 'push') { msg = 'Deleted on the other laptop, but this copy holds work that laptop did not have (or was brought back).'; btn = 'Keep mine (cancels the deletion there)'; }
        else { msg = 'You deleted this, but it was changed on the other laptop since.'; btn = 'Bring it back'; }
      } else if (k === 'folder-edited-after-delete') { msg = 'You deleted this, but the folder copy holds work you did not have. It will be kept under Deleted if you delete it anyway.'; btn = 'Delete it from the folder anyway'; }
      else {
        msg = kind === 'push' ? (c.localIsNewer ? 'Your copy is newer.' : 'The folder copy is newer.') : (c.incomingIsNewer ? 'Incoming is newer.' : 'Your copy is newer.');
        btn = kind === 'push' ? 'Overwrite the folder copy' : 'Take incoming (keeps mine in history)';
      }
      lines.push(h('div', { class: 'result' }, h('span', { class: 'tag warn' }, k === 'differs' ? 'differs' : 'deleted'), h('b', {}, c.name), h('span', { class: 'muted' }, c.project), h('span', { class: 'muted small' }, msg),
        k === 'differs' && c.diff && diffView(c.diff, null),
        h('div', { class: 'row' }, h('button', { class: 'btn small', type: 'button', onclick: () => act(c.id) }, btn))));
    }
    for (const e of res.errors || []) lines.push(h('div', { class: 'result' }, h('span', { class: 'tag err' }, 'error'), e.name ? h('b', {}, e.name) : null, h('span', { class: 'muted small' }, e.reason)));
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
      ? notice('err', tr.message)
      : h('div', {}, h('h3', {}, 'Result'), resultList(tr.data, tr.kind)));
    return h('div', { class: 'card' },
      pageHead('swap', 'Transfer between laptops', 'Everything is encrypted before it leaves this app, so the folder or file only ever holds encrypted data. Nothing is overwritten without your say-so.'),
      h('div', { class: 'grid2' },
        h('section', { class: 'route' },
          h('div', { class: 'badge' }, icon('folder', 'lg')),
          h('h2', {}, 'Synced folder'),
          h('p', {}, 'Pick a folder that Google Drive, OneDrive or a USB stick keeps in sync. On the other laptop, pick the same synced folder (its path may differ).'),
          h('label', {}, 'Folder path'), folder,
          h('div', { class: 'row' }, h('button', { class: 'btn small', type: 'button', onclick: saveFolder }, 'Save folder')),
          h('div', { class: 'actions' },
            h('button', { class: 'btn primary', type: 'button', disabled: !state.folder ? true : undefined, onclick: () => doPush([]) }, ib('upload', 'Send to folder')),
            h('button', { class: 'btn', type: 'button', disabled: !state.folder ? true : undefined, onclick: () => doPull([]) }, ib('download', 'Receive from folder')))),
        h('section', { class: 'route' },
          h('div', { class: 'badge' }, icon('archive', 'lg')),
          h('h2', {}, 'One export file'),
          h('p', {}, 'The simplest route. Export a single encrypted .ecx file, move it any way you like, then import it on the other laptop.'),
          h('div', { class: 'actions' },
            h('button', { class: 'btn primary', type: 'button', onclick: async () => {
              try { const r = await api('POST', '/api/export', {}, { blob: true }); save(r.blob, r.name || 'env-courier.ecx'); toast('Export file saved to your downloads'); } catch (e) { toast(e.message); }
            } }, ib('upload', 'Export everything'))),
          h('label', {}, 'Import an export file'), importFile)),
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
    const skippedBox = (sc) => {
      const lim = [];
      if (sc.limits && sc.limits.files) lim.push('The limit of 500 files per scan was reached, so some files were not listed. Scan a smaller folder to see the rest.');
      if (sc.limits && sc.limits.folders) lim.push('The limit of 20000 folders was reached, so the search stopped early. Scan a smaller folder.');
      if (!sc.skipped.length && !lim.length) return null;
      return h('div', {},
        lim.map((t) => notice('warn', t)),
        sc.skipped.length > 0 && h('div', { class: 'skipped' },
          h('h3', {}, `Left out (${sc.skipped.length + (sc.skippedMore || 0)})`),
          h('p', { class: 'muted small' }, 'These were not imported. Template files such as .env.example and folders like node_modules are skipped on purpose and not listed.'),
          sc.skipped.map((x) => h('div', { class: 'result' }, h('span', { class: 'tag mute' }, 'left out'), h('code', {}, x.rel), h('span', { class: 'muted small' }, x.reason))),
          sc.skippedMore > 0 && h('p', { class: 'muted small' }, `and ${sc.skippedMore} more.`)));
    };
    const scanTable = state.scan && h('div', {},
      state.scan.items.length === 0
        ? empty('search', 'No env files found', 'Check the left-out list below, or choose another folder.', true)
        : h('div', {},
          state.scan.items.map((i) => h('label', { class: 'result' },
            h('input', { type: 'checkbox', checked: state.picks.has(i.rel) ? true : undefined, disabled: i.status === 'same' ? true : undefined, onchange: (ev) => { if (ev.target.checked) state.picks.add(i.rel); else state.picks.delete(i.rel); } }),
            ' ', h('span', { class: `tag ${i.status === 'new' ? 'ok' : i.status === 'same' ? 'mute' : 'warn'}` }, i.status === 'differs' ? 'changed' : i.status),
            h('b', {}, i.project), h('code', {}, i.rel), h('span', { class: 'muted' }, `${i.vars.length} vars`))),
          h('div', { class: 'actions' }, h('button', { class: 'btn primary', type: 'button', onclick: doImportScan }, ib('check', 'Import selected')))),
      skippedBox(state.scan));

    const doPlan = async (apply, overwrite = []) => {
      try {
        state.plan = await api('POST', '/api/restore-all', { root: state.projectsRoot, apply, overwrite, mapping: state.mapping });
        state.projResult = apply ? { ok: 'Done. Differing files were left alone unless you confirmed them.' } : null;
        render();
      } catch (e) { fail(e); }
    };
    const tags = { 'will-write': ['ok', 'will create'], written: ['ok', 'created'], identical: ['mute', 'identical'], replaced: ['ok', 'replaced'], differs: ['warn', 'differs'], 'missing-folder': ['mute', 'folder not found'], error: ['err', 'error'] };
    const missingProjects = state.plan ? [...new Set(state.plan.items.filter((i) => i.status === 'missing-folder').map((i) => i.projectPath))] : [];
    const chooser = (pp) => {
      const inp = h('input', { type: 'text', value: state.mapping[pp] || '', placeholder: 'C:\\Users\\you\\Desktop\\where-it-lives-now', 'aria-label': `Folder for ${pp}` });
      return h('div', { class: 'route', 'data-project': pp },
        h('div', {}, h('b', {}, 'Project folder not found: '), h('code', {}, pp)),
        h('p', {}, 'If this project is somewhere else on this laptop, pick its folder. Its files will go inside it, in the same sub-folders as before. Nothing is guessed.'),
        h('div', { class: 'row' }, h('div', { class: 'grow' }, inp),
          h('button', { class: 'btn small', type: 'button', onclick: () => { const v = inp.value.trim(); if (v) state.mapping[pp] = v; else delete state.mapping[pp]; doPlan(false); } }, 'Use this folder')));
    };
    const planList = state.plan && (state.plan.items.length === 0
      ? empty('layers', 'Nothing to place yet', 'None of your entries know their project folder. Entries imported with Scan do.', true)
      : h('div', {},
        state.plan.unlocated > 0 && notice('warn', `${state.plan.unlocated} saved ${state.plan.unlocated === 1 ? 'file has' : 'files have'} no project folder and ${state.plan.unlocated === 1 ? 'is' : 'are'} not listed here. Restore ${state.plan.unlocated === 1 ? 'it' : 'them'} one by one from the Vault tab.`),
        state.plan.items.map((i) => {
          const [cls, label] = tags[i.status] || ['mute', i.status];
          return h('div', { class: 'result' }, h('span', { class: `tag ${cls}` }, label), h('code', {}, `${i.where}/${i.filename}`), h('span', { class: 'muted' }, i.project),
            i.status === 'missing-folder' && h('span', { class: 'muted small' }, `no folder "${i.missing}"`),
            i.reason && h('span', { class: 'muted small' }, i.reason),
            i.status === 'differs' && h('div', {}, diffView(i.diff, 'Replacing it would'),
              h('div', { class: 'row' }, h('button', { class: 'btn small', type: 'button', onclick: () => doPlan(true, [i.id]) }, 'Overwrite this file (old one kept encrypted)'))));
        }),
        missingProjects.map(chooser),
        !state.plan.apply && h('div', { class: 'actions' }, h('button', { class: 'btn primary', type: 'button', onclick: () => doPlan(true) }, ib('check', 'Create the missing files')))));

    const res = state.projResult && (state.projResult.error ? notice('err', state.projResult.error) : notice('ok', state.projResult.ok));
    const need = !state.projectsRoot;
    return h('div', { class: 'card' },
      pageHead('layers', 'Projects', 'Scan the folder that holds your projects to import their env files in one go, or put saved files back into the right project folders on a new laptop.'),
      h('label', {}, 'Projects folder (for example your Desktop)'),
      h('div', { class: 'row' }, h('div', { class: 'grow' }, root), h('button', { class: 'btn', type: 'button', onclick: saveRoot }, 'Save folder')),
      h('p', { class: 'muted small' }, 'The project name is guessed from the git remote, else the folder name.'),
      res,
      h('hr', { class: 'divider' }),
      h('h3', {}, 'Import from this laptop'),
      h('p', { class: 'muted small' }, 'Finds .env files in your projects. Only variable names are shown here, and nothing in your projects is changed.'),
      h('div', { class: 'row' }, h('button', { class: 'btn', type: 'button', disabled: need ? true : undefined, onclick: doScan }, ib('scan', 'Scan for env files'))),
      scanTable,
      h('hr', { class: 'divider' }),
      h('h3', {}, 'Restore onto this laptop'),
      h('p', { class: 'muted small' }, 'Puts each saved file back in its project folder under the folder above. Preview first; files that already exist and differ are never replaced without your click.'),
      h('div', { class: 'row' }, h('button', { class: 'btn', type: 'button', disabled: need ? true : undefined, onclick: () => doPlan(false) }, ib('tray', 'Preview restore'))),
      planList);
  }

  // ---------- shell ----------
  function render() {
    topRight.hidden = !state.unlocked;
    for (const [id, views] of [['btnVault', ['detail', 'form', 'trash']], ['btnProjects', ['projects']], ['btnTransfer', ['transfer']]]) {
      document.getElementById(id).classList.toggle('active', views.includes(state.view));
    }
    if (state.initialized === null) { root.replaceChildren(h('div', { class: 'card center' }, 'Loading')); return; }
    if (!TOKEN) {
      root.replaceChildren(h('div', { class: 'card center' }, h('div', { class: 'hero' }, logo('logo-lg')), h('h1', {}, 'Open the app from its link'), h('p', { class: 'muted' }, 'This page needs the one-time link printed in the terminal where you started env-courier (it ends with #token=...).')));
      topRight.hidden = true; return;
    }
    if (!state.unlocked) { root.replaceChildren(viewUnlock()); document.getElementById('pass')?.focus(); return; }
    const main = state.view === 'form' ? viewForm() : state.view === 'trash' ? viewTrash() : state.view === 'transfer' ? viewTransfer() : state.view === 'projects' ? viewProjects() : viewDetail();
    root.replaceChildren(h('div', { class: 'layout' }, viewSide(), main));
  }

  for (const btn of document.querySelectorAll('[data-icon]')) btn.prepend(icon(btn.dataset.icon));
  document.getElementById('btnVault').addEventListener('click', () => { state.view = 'detail'; render(); });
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
