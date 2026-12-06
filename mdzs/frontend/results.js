/* Results: reads one persisted job; it never submits a new audit. */
'use strict';
(() => {
  const M = window.MDZS, $ = M.$;
  const query = new URLSearchParams(window.location.search);
  const requested = query.get('job');
  const job = requested === null ? M.read('job') : requested;
  let timer = null, polling = false, closed = false, record = null, selectedFilter = 'all';
  const stageNames = {pending:'任务已提交',auditing:'正在分析与复核',analysis_complete:'已完成源码分析',context_complete:'已完成上下文检索',judge_complete:'已完成结论复核',completed:'审计完成',failed:'审计未完成'};
  const languageNames = {python:'Python',c:'C',cpp:'C++',java:'Java',javascript:'JavaScript',typescript:'TypeScript'};
  const progressPanel = $('progress-dot').closest('.progress-panel');
  function setProgress(title, description, state) {
    $('task-state').textContent = title; $('progress').textContent = description; progressPanel.dataset.state = state;
  }
  function filter() {
    let visible = 0;
    for (const card of $('findings').children) { card.hidden = selectedFilter !== 'all' && card.dataset.kind !== selectedFilter; if (!card.hidden) visible++; }
    $('filter-empty').hidden = visible > 0;
    for (const tab of document.querySelectorAll('[data-filter]')) {
      const active = tab.dataset.filter === selectedFilter; tab.classList.toggle('is-active', active); tab.setAttribute('aria-pressed', String(active));
    }
  }
  for (const tab of document.querySelectorAll('[data-filter]')) tab.addEventListener('click', () => { selectedFilter = tab.dataset.filter; filter(); });
  function analysisCard(title, value) {
    const card = M.node('article', undefined, 'finding'); card.dataset.kind = 'analysis';
    const header = M.node('div', undefined, 'finding-head'); header.append(M.node('h3', title));
    card.append(header, M.renderValue(value)); $('findings').append(card);
  }
  function findingCard(finding, index) {
    const card = M.node('article', undefined, 'finding'); card.dataset.kind = 'risk';
    const head = M.node('div', undefined, 'finding-head');
    const number = String(index + 1).padStart(2, '0');
    const title = finding && typeof finding === 'object' && !Array.isArray(finding) && (finding.title || finding.name);
    head.append(M.node('span', number, 'finding-number'), M.node('h3', typeof title === 'string' ? title : '漏洞证据 ' + number), M.node('span', '风险 · API 分析', 'badge'));
    card.append(head, M.renderValue(finding)); $('findings').append(card);
  }
  function show(data) {
    record = data; $('download').disabled = false;
    const raw = data.report || {}, judgment = raw.judgment || {}, usage = raw.usage || {};
    const findings = Array.isArray(judgment.findings) ? judgment.findings : [];
    const complete = data.status === 'completed', failed = data.status === 'failed';
    const risk = complete && data.predicted === true, safe = complete && data.predicted === false;
    const tone = risk ? 'risk' : safe ? 'safe' : 'error';
    $('metrics').hidden = false; $('metrics').children[0].dataset.tone = tone;
    $('vcount').textContent = risk ? '有风险' : safe ? '未发现缺陷' : failed ? '未完成' : '分析中';
    $('verdict-detail').textContent = data.policy_promoted ? '疑似结果按阳性计入' : complete ? '本次审计结论' : failed ? '未形成完整结论' : '等待模型结论';
    $('evidence-count').textContent = complete ? findings.length : findings.length ? findings.length : '—';
    $('fcount').textContent = typeof usage.requests === 'number' ? usage.requests.toLocaleString('zh-CN') : '—';
    $('pcount').textContent = typeof usage.output_tokens === 'number' ? usage.output_tokens.toLocaleString('zh-CN') : '—';
    $('task-language').textContent = languageNames[data.language] || '';
    $('task-time').textContent = typeof data.created_at === 'number' ? '提交于 ' + new Date(data.created_at * 1000).toLocaleString('zh-CN') : '';
    $('conclusion').hidden = !(complete || failed); $('conclusion').dataset.tone = tone;
    $('verdict-badge').dataset.tone = tone;
    $('verdict-badge').textContent = data.policy_promoted ? '疑似风险' : risk ? '报告风险' : safe ? '未发现缺陷' : '执行未完成';
    $('conclusion-title').textContent = data.policy_promoted ? '发现疑似代码风险' : risk ? '代码中存在模型报告的风险' : safe ? '本次审计未发现代码缺陷' : '本次审计未形成完整结论';
    $('conclusion-reason').textContent = failed ? data.error || raw.error || '任务执行中断，请查看服务日志。' : data.reason || judgment.reason || '';
    const box = $('findings'); box.replaceChildren();
    findings.forEach(findingCard);
    if (raw.analysis) analysisCard('源码分析', raw.analysis);
    if (judgment.refuted_hypotheses?.length) analysisCard('已排除的假设', judgment.refuted_hypotheses);
    if (judgment.unresolved_questions?.length) analysisCard('仍需补充的证据', judgment.unresolved_questions);
    if (data.context_mode) analysisCard('上下文范围', data.context_mode === 'verified_index' ? '使用冻结索引中与源码匹配的仓库版本，检索范围受配置限制。' : '分析本次提交的代码，未匹配到冻结仓库上下文。');
    if (data.source_code) {
      const card = M.node('article', undefined, 'finding'); card.dataset.kind = 'analysis';
      const details = M.node('details', undefined, 'source-details');
      details.append(M.node('summary', '查看本次提交的源码'), M.node('pre', data.source_code)); card.append(details); box.append(card);
    }
    $('result-count').textContent = findings.length + ' 条漏洞证据';
    $('details-panel').hidden = box.children.length === 0;
    $('waiting').hidden = complete || failed || Boolean(raw.analysis);
    if (!complete && !failed) {
      $('waiting-title').textContent = '正在分析你的代码';
      $('waiting-description').textContent = '审计结果会在当前页面自动更新，可以保持页面打开，或稍后刷新查看同一任务。';
      $('empty-workbench').hidden = true;
    }
    filter();
  }
  function clearTimer() { if (timer !== null) { clearTimeout(timer); timer = null; } }
  function showAuth(message) {
    clearTimer(); $('reauth-form').hidden = false; $('auth-message').textContent = message;
    $('result-token').value = ''; $('result-token').focus(); $('retry-view').hidden = true;
    setProgress('等待访问验证', '填写网页访问令牌后继续读取这个任务。', 'error');
  }
  async function poll() {
    if (polling || closed || !M.validJob(job)) return;
    clearTimer(); polling = true; $('retry-view').hidden = true;
    try {
      const data = await M.api('/api/jobs/' + encodeURIComponent(job));
      if (data.job_id !== job || typeof data.status !== 'string') throw Error('服务器返回的任务数据不完整');
      $('reauth-form').hidden = true; show(data);
      if (data.status === 'completed') setProgress('审计完成', '完整结论与证据已展示在下方。', 'done');
      else if (data.status === 'failed') setProgress('审计未完成', data.error || '任务执行中断，已保留可用分析。', 'error');
      else {
        setProgress(stageNames[data.stage] || stageNames[data.status] || '正在审计', '正在读取任务进度，结果会自动更新。', 'running');
        if (!closed) timer = setTimeout(poll, 1500);
      }
    } catch (error) {
      if (error.status === 401) showAuth(error.message);
      else {
        setProgress(error.status === 404 ? '任务不存在' : '结果读取暂停', error.message + (error.status === 404 ? '。请检查任务链接和服务实例。' : '。只暂停页面读取，已提交的任务不会因此停止。'), 'error');
        $('retry-view').hidden = false;
      }
    } finally { polling = false; $('reauth-submit').disabled = false; }
  }
  $('retry-view').addEventListener('click', poll);
  $('reauth-form').addEventListener('submit', event => {
    event.preventDefault(); if (polling) return;
    if (!$('result-token').value.trim()) { $('auth-message').textContent = '请填写网页访问令牌。'; return; }
    M.setToken($('result-token').value); $('reauth-submit').disabled = true; poll();
  });
  $('download').addEventListener('click', () => { if (record) M.download(record); });
  window.addEventListener('pagehide', () => { closed = true; clearTimer(); });
  window.addEventListener('pageshow', event => { if (event.persisted) { closed = false; if (!record || !['completed','failed'].includes(record.status)) poll(); } });
  if (M.validJob(job)) {
    M.write('job', job); $('job-id').textContent = job; $('results-nav').href = M.resultsURL(job);
    if (requested === null) window.history.replaceState(null, '', M.resultsURL(job));
    setProgress('正在读取任务', '审计结果会自动更新。', 'running'); poll();
  } else if (requested !== null) setProgress('任务链接无效', '请返回工作台，或使用完整的任务链接。', 'error');
})();
