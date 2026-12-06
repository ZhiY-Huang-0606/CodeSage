/* Workbench: a successful submission navigates to the separate results page. */
'use strict';
(() => {
  const M = window.MDZS, $ = M.$;
  const examples = {
    unsafe:'import sqlite3\n\ndef lookup(conn, username):\n    query = "SELECT name FROM users WHERE name = \'" + username + "\'"\n    return conn.execute(query).fetchall()\n',
    safe:'import sqlite3\n\ndef lookup(conn, username):\n    return conn.execute("SELECT name FROM users WHERE name = ?", (username,)).fetchall()\n'
  };
  const extensions = {python:'py', c:'c', cpp:'cpp', java:'java', javascript:'js', typescript:'ts'};
  const languageNames = {python:'Python', c:'C', cpp:'C++', java:'Java', javascript:'JavaScript', typescript:'TypeScript'};
  let filename = 'snippet.py', submitting = false;
  $('token').value = M.getToken();
  let draft = null;
  try { draft = JSON.parse(M.read('draft') || 'null'); } catch (_) {}
  if (draft && typeof draft.source === 'string' && Object.prototype.hasOwnProperty.call(extensions, draft.language)) {
    $('source').value = draft.source; $('language').value = draft.language;
    if (typeof draft.filename === 'string') filename = draft.filename;
  } else $('source').value = examples.unsafe;
  function saveDraft() { M.write('draft', JSON.stringify({source:$('source').value, language:$('language').value, filename})); }
  function updateEditor() {
    const source = $('source').value, count = source ? source.split('\n').length : 1;
    $('line-numbers').textContent = Array.from({length:count}, (_, i) => i + 1).join('\n');
    $('code-stats').textContent = count.toLocaleString('zh-CN') + ' 行 · ' + Array.from(source).length.toLocaleString('zh-CN') + ' 字符';
    $('language-label').textContent = languageNames[$('language').value];
    $('file-name').textContent = filename;
    $('line-numbers').style.transform = 'translateY(-' + $('source').scrollTop + 'px)';
    saveDraft();
  }
  const message = (text, error = false) => { $('hint').textContent = text; $('hint').dataset.state = error ? 'error' : 'ready'; };
  for (const name of ['unsafe','safe']) $('' + name).addEventListener('click', () => {
    $('source').value = examples[name]; $('language').value = 'python'; filename = 'snippet.py'; updateEditor();
  });
  $('source').addEventListener('input', updateEditor);
  $('source').addEventListener('scroll', () => { $('line-numbers').style.transform = 'translateY(-' + $('source').scrollTop + 'px)'; });
  $('language').addEventListener('change', () => { filename = 'snippet.' + extensions[$('language').value]; updateEditor(); });
  $('token').addEventListener('input', () => M.setToken($('token').value));
  $('upload').addEventListener('change', async event => {
    const file = event.target.files[0]; if (!file) return;
    try {
      if (file.size > 640000) throw Error('文件过大，请缩小输入范围后导入。');
      const text = await file.text();
      if (Array.from(text).length > 160000) throw Error('代码超过 160,000 字符，请缩小输入范围。');
      const language = {py:'python',c:'c',h:'c',cc:'cpp',cpp:'cpp',cxx:'cpp',hpp:'cpp',java:'java',js:'javascript',jsx:'javascript',ts:'typescript',tsx:'typescript'}[file.name.split('.').pop().toLowerCase()];
      $('source').value = text; if (language) $('language').value = language;
      filename = file.name; updateEditor(); message('文件已导入。提交后将进入审计结果页。');
    } catch (error) { message(error.message, true); }
    finally { event.target.value = ''; }
  });
  $('audit-form').addEventListener('submit', async event => {
    event.preventDefault(); if (submitting) return;
    if (!$('source').value.trim()) { message('请输入需要审计的代码。', true); $('source').focus(); return; }
    if (Array.from($('source').value).length > 160000) { message('代码超过 160,000 字符，请缩小输入范围。', true); return; }
    submitting = true; $('start').disabled = true; $('start-label').textContent = '正在提交';
    M.setToken($('token').value); saveDraft(); message('正在创建任务，完成后自动进入结果页…');
    try {
      const job = await M.api('/api/audit', {method:'POST', body:JSON.stringify({source_code:$('source').value, language:$('language').value})});
      if (!M.validJob(job.job_id)) throw Error('服务器未返回有效任务编号，请检查服务日志，确认是否已创建任务。');
      M.write('job', job.job_id);
      message('任务已提交，正在进入审计结果页…');
      window.location.assign(M.resultsURL(job.job_id));
    } catch (error) {
      message(error.message + (!error.status ? '。请求可能已送达服务器，请确认后再提交。' : ''), true);
      submitting = false; $('start').disabled = false; $('start-label').textContent = '开始审计';
      if (error.status === 401) $('token').focus();
    }
  });
  $('source').addEventListener('keydown', event => {
    if ((event.ctrlKey || event.metaKey) && event.key === 'Enter') { event.preventDefault(); $('audit-form').requestSubmit(); }
    if (event.key === 'Tab') {
      event.preventDefault(); const editor = $('source'); editor.setRangeText('    ', editor.selectionStart, editor.selectionEnd, 'end'); updateEditor();
    }
  });
  window.addEventListener('pageshow', event => {
    if (event.persisted) { submitting = false; $('start').disabled = false; $('start-label').textContent = '开始审计'; }
  });
  updateEditor();
})();
