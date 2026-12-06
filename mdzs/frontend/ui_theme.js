/* Shared page helpers; credentials stay in memory and this tab's session. */
'use strict';
(() => {
  const $ = id => document.getElementById(id);
  const keys = {token:'mdzs.web.token', draft:'mdzs.web.draft', job:'mdzs.web.last_job'};
  function read(key) { try { return sessionStorage.getItem(keys[key]); } catch (_) { return null; } }
  function write(key, value) { try { value === null ? sessionStorage.removeItem(keys[key]) : sessionStorage.setItem(keys[key], value); return true; } catch (_) { return false; } }
  let token = read('token') || '';
  function setToken(value) { token = String(value || '').trim(); return write('token', token || null); }
  function validJob(value) { return typeof value === 'string' && /^[a-f0-9]{32}$/i.test(value); }
  function resultsURL(job) { return '/static/results.html' + (validJob(job) ? '?job=' + encodeURIComponent(job) : ''); }
  class APIError extends Error { constructor(message, status = 0) { super(message); this.name = 'APIError'; this.status = status; } }
  async function api(path, options = {}) {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 20000);
    const headers = {...(options.headers || {})};
    if (options.body) headers['Content-Type'] = 'application/json';
    if (token) headers.Authorization = 'Bearer ' + token;
    try {
      const response = await fetch(path, {...options, headers, signal:controller.signal, cache:'no-store'});
      const body = await response.text();
      let data = {};
      try { if (body) data = JSON.parse(body); }
      catch (_) { throw new APIError('服务器返回了无效响应（HTTP ' + response.status + '）', response.status); }
      if (!response.ok) {
        const message = response.status === 401 ? '网页访问令牌不正确或未填写' : typeof data.detail === 'string' ? data.detail : '请求未完成（HTTP ' + response.status + '）';
        throw new APIError(message, response.status);
      }
      if (!body || !data || typeof data !== 'object') throw new APIError('服务器返回了空响应或无效数据', response.status);
      return data;
    } catch (error) {
      if (error.name === 'AbortError') throw new APIError('连接超时，请检查服务连接');
      throw error;
    } finally { clearTimeout(timeout); }
  }
  function node(tag, content, className) {
    const element = document.createElement(tag);
    if (content !== undefined && content !== null) element.textContent = String(content);
    if (className) element.className = className;
    return element;
  }
  const fieldLabels = {
    location:'漏洞位置', line:'代码行', lines:'代码行', line_start:'起始行', line_end:'结束行',
    trigger:'触发条件', condition:'触发条件', impact:'影响', evidence:'漏洞证据', evidence_lines:'证据行',
    description:'风险说明', detail:'详细说明', details:'详细说明', reason:'判定依据', rationale:'判定依据',
    type:'风险类型', category:'风险类别', cwe:'CWE 分类', cwe_id:'CWE 编号', severity:'风险等级',
    confidence:'模型置信度', title:'证据标题', name:'风险名称', code:'代码片段', snippet:'代码片段',
    source:'源码', source_code:'源码', vulnerable_code:'风险代码', excerpt:'代码摘录',
    recommendation:'建议', recommendations:'建议', remediation:'改进建议', mitigation:'缓解措施',
    fix:'修复建议', fix_suggestion:'修复建议', suggested_fix:'修复建议',
    assumptions:'依赖假设', preconditions:'前提条件', data_flow:'数据流', exploitability:'可利用条件',
    function:'函数', function_name:'函数名称', file:'文件', file_path:'文件路径', notes:'补充说明'
  };
  const label = key => Object.prototype.hasOwnProperty.call(fieldLabels, key) ? fieldLabels[key] : key;
  function renderValue(value, code = false) {
    if (Array.isArray(value)) {
      if (!value.length) return node('p', '无', 'evidence-text');
      const list = node('ul', undefined, 'value-list');
      for (const item of value) { const li = node('li'); li.append(renderValue(item, code)); list.append(li); }
      return list;
    }
    if (value !== null && typeof value === 'object') {
      const fields = node('dl', undefined, 'field-list');
      for (const [key, item] of Object.entries(value)) {
        const dd = node('dd'); dd.append(renderValue(item, /code|snippet|excerpt|source|evidence|证据/.test(key)));
        fields.append(node('dt', label(key)), dd);
      }
      return fields;
    }
    const text = value === null || value === undefined ? '—' : typeof value === 'boolean' ? (value ? '是' : '否') : String(value);
    return node(code ? 'pre' : 'p', text, code ? 'evidence-block' : 'evidence-text');
  }
  function setupHeader() {
    const link = $('results-nav');
    const job = read('job');
    if (link && validJob(job)) link.href = resultsURL(job);
    const guide = $('usage-guide');
    if (guide) {
      const close = () => guide.close();
      $('open-guide')?.addEventListener('click', () => guide.showModal());
      $('close-guide')?.addEventListener('click', close);
      $('guide-done')?.addEventListener('click', close);
    }
    api('/api/health').then(data => {
      $('mode').textContent = 'API · ' + (data.model || '已连接');
      $('mode').dataset.state = 'ready';
      if (!data.model_key_configured && $('hint')) {
        $('hint').textContent = '服务器尚未配置模型 API 密钥，请联系管理员。';
        $('hint').dataset.state = 'error';
      }
    }).catch(() => { $('mode').textContent = '服务未连接'; $('mode').dataset.state = 'error'; });
  }
  function download(data) {
    const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], {type:'application/json;charset=utf-8'}));
    const link = node('a'); link.href = url; link.download = 'mdzs-audit-' + (validJob(data.job_id) ? data.job_id : 'report') + '.json';
    document.body.append(link); link.click(); link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  window.MDZS = {$, read, write, getToken:() => token, setToken, validJob, resultsURL, api, node, renderValue, download};
  setupHeader();
})();
