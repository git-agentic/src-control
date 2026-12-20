const $ = selector => document.querySelector(selector);
const view = $('#view'), login = $('#login'), nav = $('nav');
const enc = encodeURIComponent;
const short = sha => sha.slice(0, 8);
let token, page = new AbortController();

function node(tag, ...children) {
  const element = document.createElement(tag);
  element.append(...children);
  return element;
}

function box(style, ...children) {
  const div = node('div', ...children);
  div.className = style;
  return div;
}

function button(label, action, style = '') {
  const b = node('button', label);
  b.className = style;
  b.onclick = action;
  return b;
}

const badge = value => box('badge ' + value.toLowerCase(), value);
const row = (...items) => box('row', ...items);
const panel = items => items.length ? box('panel', ...items) : node('p', 'Nothing here yet.');
const title = text => node('h1', text);

function report(error) {
  $('#error').textContent = error.message;
  $('#error').scrollIntoView({block: 'nearest'});
}

function reset() {
  page.abort();
  page = new AbortController();
  for (const element of [view, nav, $('#error'), $('#events'), $('#live')]) element.replaceChildren();
  $('aside').hidden = true;
}

function logout() {
  reset();
  token = '';
  login.reset();
  $('#workspace').hidden = $('#out').hidden = true;
  login.hidden = false;
  $('#token').focus();
}

$('#out').onclick = logout;
window.addEventListener('pagehide', logout);
if (!window.isSecureContext) {
  $('#token').disabled = $('#login button').disabled = true;
  report(new Error('Use HTTPS or a loopback address.'));
}
login.onsubmit = event => {
  event.preventDefault();
  token = $('#token').value.trim();
  login.reset();
  show(repositories);
};

// Tie requests to a single screen. A late response cannot repopulate a signed-out tab.
function show(render, repo, tab) {
  reset();
  const {signal} = page;
  const root = repo ? '/repos/' + repo.full_name.split('/').map(enc).join('/') : '';
  const actions = new Set();
  async function api(path, body, extra) {
    const headers = {...extra, Authorization: 'token ' + token};
    if (body) headers['Content-Type'] = 'application/json';
    const response = await fetch('/api/v1' + root + path, {
      signal, headers, mode:'same-origin', credentials:'omit', cache:'no-store', redirect:'error',
      method: body ? 'POST' : 'GET', body: JSON.stringify(body)
    });
    if (!response.ok) {
      const detail = await response.json().catch(() => ({}));
      throw Object.assign(new Error(response.status + ' · ' + (detail.message || response.statusText)),
        {status: response.status});
    }
    if (body) return;
    for (const action of (response.headers.get('x-sc-actions') || '').split(',')) {
      if (action) actions.add(action);
    }
    return path.endsWith('.diff') ? response.text() : response.json();
  }

  function fail(error) {
    if (signal.aborted) return;
    if (!login.hidden || [401,403].includes(error.status)) logout();
    else view.replaceChildren(node('p', 'Unable to load this view.'));
    report(error);
  }

  const go = (name, render) => show(render, repo, name);
  view.append(node('p', 'Loading…'));
  if (repo) {
    nav.append(button('Repositories', () => show(repositories)), node('strong', repo.full_name));
    for (const [name, render] of Object.entries({'Pull requests': pulls, Files: files, Branches: branches, History: historyList})) {
      const b = button(name, () => go(name, render));
      if (name === tab) b.setAttribute('aria-current', 'page');
      nav.append(b);
    }
    $('aside').hidden = false;
  }
  const ctx = {api, repo, go, signal, actions};
  render(ctx).then(content => {
    if (signal.aborted) return;
    login.hidden = true;
    $('#workspace').hidden = $('#out').hidden = false;
    view.replaceChildren(...content);
    view.focus();
    if (repo) activity(ctx).catch(error => {
      if (signal.aborted) return;
      if ([401,403,404].includes(error.status)) {
        logout();
        return report(error);
      }
      $('#live').replaceChildren(button('Reconnect', () => show(render, repo, tab)));
    });
  }).catch(fail);
}

async function activity({api, signal, update}) {
  let after = 0;
  const list = $('#events');
  $('#live').textContent = '● LIVE';
  while (!signal.aborted) {
    const events = await api('/sc/events?wait=1&after=' + after);
    signal.throwIfAborted();
    for (const event of events) {
      after = event.id;
      const label = event.context || event.kind + (event.number ? ' #' + event.number : '');
      list.prepend(node('div', node('strong', label), node('small', short(event.tip) + ' · ' + event.state)));
      if (list.childElementCount > 10) list.lastChild.remove();
    }
    if (update && events.length) await update(events);
  }
}

function pages(index, count, open, limit = 50) {
  const bar = box('actions');
  if (index > 1) bar.append(button('Previous', () => open(index - 1)));
  if (count === limit) bar.append(button('Next', () => open(index + 1)));
  return bar;
}

async function repositories({api}, index = 1, query = '') {
  const {data} = await api('/repos/search?sort=alpha&limit=50&page=' + index + '&q=' + enc(query));
  const open = (i, q = query) => show(ctx => repositories(ctx, i, q));
  const search = node('input');
  search.type = 'search';
  search.value = query;
  search.placeholder = 'Search repositories';
  search.setAttribute('aria-label', search.placeholder);
  const form = node('form', search);
  form.onsubmit = event => { event.preventDefault(); open(1, search.value); };
  return [title('Repositories'), form, node('h2', query ? 'Search results' : 'Your workspace'),
    panel(data.map(r => row(node('strong', button(r.full_name, () => show(pulls, r, 'Pull requests'), 'link')),
      node('small', r.default_branch), badge(r.private ? 'Private' : 'Public'), ...(r.description ? [node('p', r.description)] : [])))),
    pages(index, data.length, open)];
}

async function branches({api, go}, index = 1) {
  const rows = await api('/branches?limit=50&page=' + index) || [];
  return [title('Branches'), panel(rows.map(b => row(
    node('strong', button(b.name, () => go('Files', ctx => files(ctx, b.commit.id)), 'link')),
    node('code', short(b.commit.id)), button('View history', () => go('History', ctx => historyList(ctx, b.commit.id)))))),
    pages(index, rows.length, i => go('Branches', ctx => branches(ctx, i)))];
}

async function defaultBranch(api) {
  const repo = await api('');
  return repo.empty ? null : repo.default_branch;
}

async function historyList({api, go}, ref, index = 1) {
  ref ??= await defaultBranch(api);
  if (!ref) return [title('History'), node('p', 'No commits yet.')];
  const rows = await api('/commits?sha=' + enc(ref) + '&limit=50&page=' + index) || [];
  return [title('History'), node('small', ref), panel(rows.map(c => row(
    node('strong', button(c.commit.message.split('\n')[0] || short(c.sha), () => go('Files', ctx => files(ctx, c.sha)), 'link')),
    node('small', c.commit.author.name + ' · ' + short(c.sha))))),
    pages(index, rows.length, i => go('History', ctx => historyList(ctx, ref, i)))];
}

async function files({api, go}, ref, path = '') {
  ref ??= await defaultBranch(api);
  if (!ref) return [title('Files'), node('p', 'No files yet.')];
  const item = await api('/contents' + (path ? '/' + path.split('/').map(enc).join('/') : '') + '?ref=' + enc(ref));
  const open = path => go('Files', ctx => files(ctx, ref, path));
  const bar = box('actions', node('code', ref));
  if (path) bar.append(button('Parent directory', () => open(path.split('/').slice(0,-1).join('/'))));
  const content = [title(path || 'Files'), bar];
  if (Array.isArray(item)) {
    content.push(panel(item.map(f => row(node('strong', button(f.name, () => open(f.path), 'link')),
      node('small', f.type === 'dir' ? 'Directory' : f.size + ' B')))));
  } else {
    let text;
    if (item.encoding === 'base64' && item.content != null && item.size <= 512000) {
      try {
        const bytes = Uint8Array.from(atob(item.content), c => c.charCodeAt(0));
        if (!bytes.includes(0)) text = new TextDecoder('utf-8', {fatal:true}).decode(bytes);
      } catch { /* No text preview. */ }
    }
    content.push(text == null ? node('p', 'Preview unavailable. Open locally to inspect this file.') : node('pre', text));
  }
  return content;
}

async function pulls({api, go, signal, repo}, index = 1, state = 'open') {
  const rows = await api('/pulls?limit=10&page=' + index + '&state=' + state) || [];
  const open = (i, filter = state) => go('Pull requests', ctx => pulls(ctx, i, filter));
  const results = rows.map(p => {
    const summary = node('small', p.head.ref + ' → ' + p.base.ref);
    if (p.state === 'open') {
      Promise.all([api('/commits/' + p.head.sha + '/status'), api('/pulls/' + p.number + '/reviews?limit=50')])
        .then(([checks, reviews]) => {
          const decisions = (reviews || []).filter(r => r.commit_id === p.head.sha && !r.dismissed && ['APPROVED','REQUEST_CHANGES'].includes(r.state));
          summary.append(' · ', checks.statuses ? checks.state : 'No checks', ' · ',
            decisions.length ? 'Reviewed' : reviews?.length === 50 ? 'See reviews' : 'Awaiting review');
        }).catch(() => { if (!signal.aborted) summary.append(' · Summary unavailable'); });
    }
    return row(node('small', '#' + p.number),
      node('strong', button(p.title, () => go('Pull requests', ctx => detail(ctx, p.number)), 'link')),
      badge(p.merged ? 'Merged' : p.state), node('p', summary));
  });
  if (!rows.length && repo.empty && !await defaultBranch(api)) return [title('Empty repository'),
    node('p', 'Push your first branch with Git, then reopen this repository.'), node('pre', repo.clone_url)];
  return [title('Pull requests'), box('actions', button('Open', () => open(1,'open')),
    button('Closed', () => open(1,'closed'))), panel(results), pages(index, rows.length, open, 10)];
}

async function detail(ctx, number) {
  const {api, go, signal, repo, actions} = ctx;
  const path = '/pulls/' + number, commentsPath = '/issues/' + number + '/comments';
  const p = await api(path);
  const head = p.head.sha;
  const pin = {'X-SC-Head': head, 'X-SC-Base': enc(p.base.ref)};
  const [diff, checks, reviews, comments] = await Promise.all([
    api(path + '.diff', undefined, pin), api('/commits/' + head + '/status?limit=50'),
    api(path + '/reviews?limit=50'), api(commentsPath + '?limit=50').catch(error => {
      if (error.status !== 403) throw error;
      return null;
    })
  ]);
  const reload = () => go('Pull requests', ctx => detail(ctx, number));
  const checkRows = data => panel((data.statuses || []).map(s => row(node('strong', s.context), badge(s.status))));
  const currentChecks = node('div', checkRows(checks));
  ctx.update = async events => {
    if (events.some(e => e.kind === 'status' && e.tip === head)) {
      currentChecks.replaceChildren(checkRows(await api('/commits/' + head + '/status?limit=50')));
    }
  };
  const result = [
    box('actions', badge(p.merged ? 'Merged' : p.state), node('small', '#' + number),
      node('code', p.head.ref + ' → ' + p.base.ref), button('Refresh', reload)),
    title(p.title), node('p', p.body), node('h2', 'Checks · ' + short(head)),
    currentChecks,
    node('h2', 'Changes'), node('pre', diff || 'No changes'),
    node('h2', 'Reviews'), panel((reviews || []).map(r => row(node('strong', r.user.login),
      node('small', short(r.commit_id)), badge(r.dismissed ? 'Dismissed' : r.state), node('p', r.body)))),
    node('h2', 'Comments'), comments ? panel(comments.map(c => row(node('strong', c.user.login), node('p', c.body))))
      : node('p', 'Comments require read:issue access.')
  ];
  if ([reviews, comments, checks.statuses].some(items => items?.length === 50))
    result.push(node('p', 'Showing up to 50 entries per section. Use the API for additional pages.'));
  const open = p.state === 'open';
  if (open) result.push(node('p', p.mergeable ? 'No Git conflicts. The server enforces permissions and required checks at merge.' : 'This pull cannot merge cleanly.'));
  if (!actions.size) return result;

  const input = node('textarea');
  const controls = box('actions');
  async function submit(action) {
    const body = input.value.trim();
    if (action === 'comment' && !body) return input.focus();
    if (action === 'merge' && !confirm('Merge ' + repo.full_name + ' #' + number + ' at ' + head + ' into ' + p.base.ref + '?')) return;
    for (const b of controls.children) b.disabled = true;
    try {
      if (action === 'merge') await api(path + '/merge', {Do:'merge', head_commit_id:head}, pin);
      else if (action === 'comment') await api(commentsPath, {body});
      else await api(path + '/reviews', {event:action, body}, pin);
      if (!signal.aborted) reload();
    } catch (error) {
      if (!signal.aborted) report(error);
      for (const b of controls.children) b.disabled = false;
    }
  }
  if (actions.has('comment')) controls.append(button('Post comment', () => submit('comment')));
  if (open && actions.has('review')) controls.append(button('Request changes', () => submit('REQUEST_CHANGES')),
    button('Approve', () => submit('APPROVE')));
  if (controls.childElementCount) result.push(node('label', 'Comment', input));
  if (open && p.mergeable && actions.has('merge')) controls.append(button('Merge', () => submit('merge'), 'primary'));
  result.push(controls);
  return result;
}
