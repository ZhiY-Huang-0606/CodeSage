import axios from 'axios'

const api = axios.create({
  baseURL: '/api',
  timeout: 120000,
  headers: { 'Content-Type': 'application/json' },
})

export interface VulnerabilityItem {
  cwe_id: string
  cwe_name: string
  severity: string
  line_number: number
  function_name: string
  description: string
  root_cause: string
  impact: string
  cvss_score: number
  cvss_vector: string
  code_snippet: string
}

export interface FixItem {
  cwe_id: string
  function_name: string
  original_code: string
  fixed_code: string
  diff: string
  explanation: string
  verification_passed: boolean
}

export interface AuditResponse {
  job_id: string
  status: string
  filepath: string
  language: string
  total_lines: number
  vulnerabilities: VulnerabilityItem[]
  fixes: FixItem[]
  execution_time_seconds: number
  summary: string
}

export interface AuditRequest {
  source_code: string
  language: string
  filepath?: string
  llm_backend?: string
  model_name?: string
}

export interface JobSubmitted {
  job_id: string
  status: string
}

export interface JobProgress {
  job_id: string
  status: string
  progress: number
  error?: string
}

export async function auditCode(req: AuditRequest): Promise<JobSubmitted> {
  const { data } = await api.post<JobSubmitted>('/audit', req)
  return data
}

export async function uploadAndAudit(file: File, backend?: string, model?: string): Promise<JobSubmitted> {
  const formData = new FormData()
  formData.append('file', file)
  const params = new URLSearchParams()
  if (backend) params.append('llm_backend', backend)
  if (model) params.append('model_name', model)

  const { data } = await api.post<JobSubmitted>(
    `/upload?${params.toString()}`, formData,
    { headers: { 'Content-Type': 'multipart/form-data' } },
  )
  return data
}

export async function getJobResult(jobId: string): Promise<AuditResponse> {
  const { data } = await api.get<AuditResponse>(`/jobs/${jobId}`)
  return data
}

export function connectAuditWebSocket(
  jobId: string,
  onMessage: (msg: JobProgress) => void,
  onClose?: () => void,
): WebSocket {
  const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
  const wsUrl = `${protocol}//${window.location.host}/ws/audit/${jobId}`
  const ws = new WebSocket(wsUrl)

  ws.onmessage = (e) => {
    try {
      const msg = JSON.parse(e.data)
      onMessage(msg)
    } catch { /* ignore parse errors */ }
  }

  ws.onclose = () => onClose?.()

  return ws
}

export async function getKnowledgeStats() {
  const { data } = await api.get('/knowledge/stats')
  return data
}

export async function getHealth() {
  const { data } = await api.get('/health')
  return data
}

export interface CweEntry {
  cwe_id: string
  name: string
  description: string
  common_languages: string[]
  severity: string
  mitigation: string
  code_example_vuln: string
  code_example_fix: string
  cwe_url: string
}

export interface OwaspEntry {
  rank: string
  name: string
  cwe_ids: string[]
}

export async function getCweList(): Promise<{ cwes: CweEntry[]; total: number }> {
  const { data } = await api.get('/knowledge/cwes')
  return data
}

export async function getOwaspList(): Promise<{ owasp_top10: OwaspEntry[]; total: number }> {
  const { data } = await api.get('/knowledge/owasp')
  return data
}
