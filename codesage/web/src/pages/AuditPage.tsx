import React, { useState, useRef, useEffect, useCallback } from 'react'
import {
  Card, Input, Select, Button, Space, Typography, Tabs,
  Tag, Collapse, Spin, Upload, message, Statistic, Row, Col,
  Empty, Progress,
} from 'antd'
import {
  SecurityScanOutlined, UploadOutlined, CodeOutlined,
  BugOutlined, CheckCircleOutlined, ClockCircleOutlined,
  WarningOutlined, FileTextOutlined,
} from '@ant-design/icons'
import ReactMarkdown from 'react-markdown'
import {
  auditCode, uploadAndAudit, getJobResult, connectAuditWebSocket,
  AuditResponse, VulnerabilityItem, FixItem, JobProgress,
} from '../api/client'
import VulnerabilityCard from '../components/VulnerabilityCard'
import FixCard from '../components/FixCard'

const { TextArea } = Input
const { Title, Text } = Typography
const { Option } = Select

const LANGUAGES = [
  { value: 'python', label: 'Python' },
  { value: 'javascript', label: 'JavaScript' },
  { value: 'typescript', label: 'TypeScript' },
  { value: 'java', label: 'Java' },
  { value: 'go', label: 'Go' },
  { value: 'c', label: 'C' },
  { value: 'cpp', label: 'C++' },
  { value: 'rust', label: 'Rust' },
  { value: 'php', label: 'PHP' },
  { value: 'ruby', label: 'Ruby' },
]

const SAMPLE_CODE: Record<string, string[]> = {
  python: [
    // Sample 1: SQL Injection
    `import sqlite3
from flask import request

def get_user(username):
    """Get user by username."""
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    # VULNERABLE: SQL injection
    query = f"SELECT * FROM users WHERE username = '{username}'"
    cursor.execute(query)
    return cursor.fetchone()

@app.route("/user/<username>")
def user_profile(username):
    user = get_user(username)
    return {"id": user[0], "name": user[1]}`,
    // Sample 2: Command Injection
    `import os
from flask import request

@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    # VULNERABLE: Command injection
    result = os.popen(f"ping -c 1 {host}").read()
    return {"output": result}`,
    // Sample 3: Path Traversal
    `from flask import request, send_file

@app.route("/download")
def download():
    filename = request.args.get("file")
    # VULNERABLE: Path traversal
    return send_file(f"/var/data/{filename}")`,
  ],
  javascript: [
    // Sample 1: XSS via innerHTML
    `function displayProfile(user) {
  const div = document.getElementById('profile');
  // VULNERABLE: XSS via innerHTML
  div.innerHTML = '<h2>' + user.name + '</h2>'
    + '<p>' + user.bio + '</p>';
}`,
    // Sample 2: eval injection
    `function calculate(expression) {
  // VULNERABLE: eval injection
  return eval(expression);
}

// User-controlled input flows to eval
const userInput = new URLSearchParams(location.search).get('expr');
calculate(userInput);`,
    // Sample 3: Prototype pollution
    `function mergeConfig(target, source) {
  for (let key in source) {
    if (typeof source[key] === 'object') {
      if (!target[key]) target[key] = {};
      mergeConfig(target[key], source[key]);
    } else {
      // VULNERABLE: Prototype pollution
      target[key] = source[key];
    }
  }
  return target;
}

const cfg = mergeConfig({}, JSON.parse(userJson));`,
  ],
  typescript: [
    // Sample 1: SQL Injection in TypeORM
    `import { getConnection } from "typeorm";

async function searchUsers(keyword: string) {
  const conn = getConnection();
  // VULNERABLE: Raw SQL injection
  const users = await conn.query(
    \`SELECT * FROM users WHERE name LIKE '%\${keyword}%'\`
  );
  return users;
}`,
    // Sample 2: Unsafe dynamic import
    `async function loadPlugin(pluginName: string) {
  // VULNERABLE: Dynamic import with user-controlled path
  const plugin = await import(\`./plugins/\${pluginName}\`);
  return plugin.default();
}

// User input: pluginName = "../../malicious"
loadPlugin(req.params.plugin);`,
    // Sample 3: Insecure deserialization
    `interface UserData {
  role: string;
  permissions: string[];
}

function parseUser(json: string): UserData {
  // VULNERABLE: No validation, type confusion possible
  const obj = JSON.parse(json) as UserData;
  if (obj.role === 'admin') {
    grantAdminAccess();
  }
  return obj;
}`,
  ],
  java: [
    // Sample 1: SQL Injection
    `import java.sql.*;

public class UserService {
    public ResultSet getUser(String username) throws Exception {
        Connection conn = DriverManager.getConnection("jdbc:mysql://localhost/db");
        Statement stmt = conn.createStatement();
        String query = "SELECT * FROM users WHERE username = '" + username + "'";
        return stmt.executeQuery(query);
    }
}`,
    // Sample 2: XXE (XML External Entity)
    `import javax.xml.parsers.*;
import org.xml.sax.InputSource;
import java.io.StringReader;

public class XmlParser {
    public Document parse(String xml) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        // VULNERABLE: XXE — external entities not disabled
        DocumentBuilder builder = factory.newDocumentBuilder();
        return builder.parse(new InputSource(new StringReader(xml)));
    }
}`,
    // Sample 3: Path Traversal
    `import java.io.*;
import java.nio.file.*;

public class FileService {
    public byte[] readFile(String filename) throws IOException {
        // VULNERABLE: Path traversal
        Path path = Paths.get("/var/data", filename);
        return Files.readAllBytes(path);
    }
}`,
  ],
  go: [
    // Sample 1: SQL Injection
    `package main

import (
    "database/sql"
    "fmt"
)

func getUser(db *sql.DB, username string) (*User, error) {
    // VULNERABLE: SQL injection via string formatting
    query := fmt.Sprintf(
        "SELECT * FROM users WHERE username = '%s'",
        username,
    )
    return db.Query(query)
}`,
    // Sample 2: Command Injection
    `package main

import (
    "net/http"
    "os/exec"
)

func pingHandler(w http.ResponseWriter, r *http.Request) {
    host := r.URL.Query().Get("host")
    // VULNERABLE: Command injection
    cmd := exec.Command("sh", "-c", "ping -c 1 "+host)
    out, _ := cmd.Output()
    w.Write(out)
}`,
    // Sample 3: Insecure file serving
    `package main

import (
    "io/ioutil"
    "net/http"
    "path/filepath"
)

func downloadHandler(w http.ResponseWriter, r *http.Request) {
    filename := r.URL.Query().Get("file")
    // VULNERABLE: Path traversal
    data, _ := ioutil.ReadFile(
        filepath.Join("/var/data", filename),
    )
    w.Write(data)
}`,
  ],
  c: [
    // Sample 1: Buffer overflow (strcpy)
    `#include <stdio.h>
#include <string.h>

void process_input(const char *input) {
    char buffer[64];
    // VULNERABLE: Buffer overflow — no bounds check
    strcpy(buffer, input);
    printf("Processed: %s\\n", buffer);
}

int main(int argc, char *argv[]) {
    if (argc > 1) process_input(argv[1]);
    return 0;
}`,
    // Sample 2: Format string vulnerability
    `#include <stdio.h>

void log_message(const char *msg) {
    // VULNERABLE: Format string — user input as format
    printf(msg);
}

int main(int argc, char *argv[]) {
    if (argc > 1) log_message(argv[1]);
    return 0;
}`,
    // Sample 3: Integer overflow + heap
    `#include <stdlib.h>
#include <string.h>

void *clone_buffer(const void *src, unsigned short len) {
    // VULNERABLE: Integer overflow if len * 2 wraps
    void *dst = malloc(len * 2);
    if (dst) memcpy(dst, src, len);
    return dst;
}`,
  ],
  cpp: [
    // Sample 1: Buffer overflow (std::copy)
    `#include <cstring>
#include <iostream>

void process(const char* input) {
    char buf[64];
    // VULNERABLE: Buffer overflow
    std::strcpy(buf, input);
    std::cout << buf << std::endl;
}`,
    // Sample 2: Use-after-free
    `#include <string>

class Connection {
public:
    std::string host;
    void send(const std::string& data) { /* ... */ }
};

void handle(Connection* conn) {
    // VULNERABLE: use-after-free
    delete conn;
    conn->send("bye");
}`,
    // Sample 3: Unsafe deserialization
    `#include <fstream>
#include <cstring>

struct Packet {
    uint32_t size;
    char data[];
};

void parse_packet(const char* raw) {
    // VULNERABLE: No bounds check, crafted size field
    auto* pkt = reinterpret_cast<const Packet*>(raw);
    char buf[256];
    memcpy(buf, pkt->data, pkt->size);  // unchecked size
}`,
  ],
  rust: [
    // Sample 1: Unsafe raw pointer
    `use std::ffi::CStr;

fn process_input(input: &str) {
    let ptr = input.as_ptr() as *const i8;
    // VULNERABLE: unsafe block with raw pointer
    unsafe {
        let cstr = CStr::from_ptr(ptr);
        println!("{:?}", cstr);
    }
}`,
    // Sample 2: Command injection
    `use std::process::Command;

fn ping(host: &str) -> String {
    // VULNERABLE: Shell command injection
    let output = Command::new("sh")
        .arg("-c")
        .arg(format!("ping -c 1 {}", host))
        .output()
        .expect("failed");
    String::from_utf8_lossy(&output.stdout).into()
}`,
    // Sample 3: Unsafe mutable static
    `static mut COUNTER: u32 = 0;

fn increment(data: &[u8]) {
    // VULNERABLE: unsafe mutable static + data race
    unsafe {
        COUNTER += 1;
        if data.len() > 1024 {
            let ptr = data.as_ptr();
            // danger: unchecked pointer arithmetic
        }
    }
}`,
  ],
  php: [
    // Sample 1: SQL Injection
    `<?php
function getUser($username) {
    $conn = new mysqli("localhost", "root", "", "db");
    // VULNERABLE: SQL injection
    $query = "SELECT * FROM users WHERE username = '$username'";
    $result = $conn->query($query);
    return $result->fetch_assoc();
}

$user = getUser($_GET['username']);
echo json_encode($user);`,
    // Sample 2: Command Injection
    `<?php
function createBackup($filename) {
    // VULNERABLE: Command injection
    $cmd = "tar -czf /backups/$filename.tar.gz /var/www";
    shell_exec($cmd);
}

$file = $_POST['name'];
createBackup($file);`,
    // Sample 3: File inclusion
    `<?php
function loadTemplate($page) {
    // VULNERABLE: Local file inclusion
    include("/var/www/templates/" . $page . ".php");
}

$template = $_GET['page'] ?? 'home';
loadTemplate($template);`,
  ],
  ruby: [
    // Sample 1: SQL Injection
    `require 'sinatra'
require 'sqlite3'

get '/user/:username' do
  db = SQLite3::Database.new('users.db')
  # VULNERABLE: SQL injection
  query = "SELECT * FROM users WHERE username = '#{params[:username]}'"
  db.execute(query).to_json
end`,
    // Sample 2: Command Injection
    `require 'sinatra'

get '/ping' do
  host = params[:host]
  # VULNERABLE: Command injection via backticks
  result = \`ping -c 1 #{host}\`
  { output: result }.to_json
end`,
    // Sample 3: Unsafe deserialization
    `require 'sinatra'

post '/import' do
  data = params[:data]
  # VULNERABLE: Unsafe YAML deserialization
  obj = YAML.load(data)
  obj.process
end`,
  ],
}

const STAGE_LABELS: Record<string, string> = {
  pending: 'Pending...',
  analyzing: 'Analyzing code...',
  auditing: 'Detecting vulnerabilities...',
  planning: 'Planning fixes...',
  fixing: 'Generating patches...',
  verifying: 'Verifying fixes...',
  completed: 'Completed',
  failed: 'Failed',
}

const AuditPage: React.FC = () => {
  const [sourceCode, setSourceCode] = useState('')
  const [language, setLanguage] = useState('python')
  const [loading, setLoading] = useState(false)
  const [result, setResult] = useState<AuditResponse | null>(null)
  const [error, setError] = useState<string | null>(null)

  // WebSocket progress state
  const [jobProgress, setJobProgress] = useState<JobProgress | null>(null)
  const wsRef = useRef<WebSocket | null>(null)

  // Cleanup WebSocket on unmount
  useEffect(() => {
    return () => { wsRef.current?.close() }
  }, [])

  const startAudit = useCallback((jobId: string) => {
    setJobProgress({ job_id: jobId, status: 'pending', progress: 0 })

    const ws = connectAuditWebSocket(
      jobId,
      (msg: JobProgress) => {
        setJobProgress(msg)
        if (msg.status === 'completed' || msg.status === 'failed') {
          // Fetch full result from REST
          getJobResult(jobId).then(data => {
            setResult(data)
            setLoading(false)
            if (data.vulnerabilities?.length === 0) {
              message.success('No vulnerabilities found!')
            } else if (data.vulnerabilities?.length) {
              message.info(`Found ${data.vulnerabilities.length} vulnerabilities`)
            }
          }).catch(() => {
            if (msg.status === 'failed') {
              setError(msg.error || 'Audit failed')
              setLoading(false)
            }
          })
          ws.close()
        }
      },
      () => {
        // WebSocket closed — if still loading, fetch result as fallback
        if (loading) {
          getJobResult(jobId).then(data => {
            setResult(data)
            setLoading(false)
          }).catch(() => {})
        }
      },
    )

    wsRef.current = ws
  }, [loading])

  const handleAudit = async () => {
    if (!sourceCode.trim()) {
      message.warning('Please enter source code to audit')
      return
    }
    setLoading(true)
    setError(null)
    setResult(null)
    setJobProgress(null)

    try {
      const { job_id } = await auditCode({
        source_code: sourceCode,
        language,
        filepath: '<inline>',
      })
      startAudit(job_id)
    } catch (e: any) {
      setError(e.response?.data?.detail || e.message)
      message.error('Audit failed: ' + (e.response?.data?.detail || e.message))
      setLoading(false)
    }
  }

  const handleUpload = async (file: File) => {
    setLoading(true)
    setError(null)
    setResult(null)
    setJobProgress(null)

    try {
      const { job_id } = await uploadAndAudit(file)
      startAudit(job_id)
    } catch (e: any) {
      setError(e.message)
      message.error('Upload audit failed')
      setLoading(false)
    }
    return false // prevent default upload
  }

  const sampleIndexRef = useRef<Record<string, number>>({})
  const [sampleNum, setSampleNum] = useState<Record<string, number>>({})

  const loadSample = (lang: string) => {
    const samples = SAMPLE_CODE[lang]
    if (!samples || samples.length === 0) {
      setSourceCode('')
      setLanguage(lang)
      return
    }
    const idx = sampleIndexRef.current[lang] ?? 0
    setSourceCode(samples[idx])
    setLanguage(lang)
    const total = samples.length
    setSampleNum(prev => ({ ...prev, [lang]: (idx % total) + 1 }))
    sampleIndexRef.current[lang] = (idx + 1) % total
  }

  const sampleLabel = (lang: string) => {
    const total = SAMPLE_CODE[lang]?.length || 0
    if (total <= 1) return 'Load Sample'
    const num = sampleNum[lang] || 1
    return `Load Sample (${num}/${total})`
  }

  const severityCounts = result?.vulnerabilities.reduce((acc, v) => {
    acc[v.severity.toLowerCase()] = (acc[v.severity.toLowerCase()] || 0) + 1
    return acc
  }, {} as Record<string, number>) || {}

  return (
    <div>
      {/* Input Section */}
      <Card title={<><CodeOutlined /> Source Code Input</>} style={{ marginBottom: 24 }}>
        <Space direction="vertical" style={{ width: '100%' }} size="middle">
          <Space>
            <Select value={language} onChange={setLanguage} style={{ width: 150 }}>
              {LANGUAGES.map(l => (
                <Option key={l.value} value={l.value}>{l.label}</Option>
              ))}
            </Select>
            <Button onClick={() => loadSample(language)}>{sampleLabel(language)}</Button>
            <Upload
              accept=".py,.js,.ts,.jsx,.tsx,.java,.go,.c,.cpp,.rs,.php,.rb"
              showUploadList={false}
              beforeUpload={handleUpload}
            >
              <Button icon={<UploadOutlined />}>Upload File</Button>
            </Upload>
          </Space>

          <TextArea
            value={sourceCode}
            onChange={e => setSourceCode(e.target.value)}
            placeholder={`Enter ${language} source code to audit for security vulnerabilities...`}
            rows={12}
            style={{ fontFamily: 'monospace', fontSize: 13 }}
            className="code-block"
          />

          <Button
            type="primary"
            size="large"
            icon={<SecurityScanOutlined />}
            onClick={handleAudit}
            loading={loading}
            block
          >
            {loading ? 'Auditing...' : 'Run Security Audit'}
          </Button>
        </Space>
      </Card>

      {/* Progress Section */}
      {loading && jobProgress && (
        <Card style={{ marginBottom: 24 }}>
          <Space direction="vertical" style={{ width: '100%' }} size="small">
            <div style={{ display: 'flex', justifyContent: 'space-between' }}>
              <Text strong>
                {STAGE_LABELS[jobProgress.status] || jobProgress.status}
              </Text>
              <Text type="secondary">
                {Math.round(jobProgress.progress * 100)}%
              </Text>
            </div>
            <Progress
              percent={Math.round(jobProgress.progress * 100)}
              status={jobProgress.status === 'failed' ? 'exception' : 'active'}
              showInfo={false}
            />
            {jobProgress.status === 'failed' && (
              <Text type="danger">{jobProgress.error || 'Audit failed'}</Text>
            )}
          </Space>
        </Card>
      )}

      {/* Legacy spinner (shown briefly before WebSocket connects) */}
      {loading && !jobProgress && (
        <Card>
          <Spin tip="Submitting audit job...">
            <div style={{ padding: 50 }} />
          </Spin>
        </Card>
      )}

      {error && (
        <Card style={{ marginBottom: 24, borderColor: '#ff4d4f' }}>
          <Space>
            <WarningOutlined style={{ color: '#ff4d4f' }} />
            <Text type="danger">{error}</Text>
          </Space>
        </Card>
      )}

      {result && (
        <>
          {/* Summary Stats */}
          <Row gutter={16} style={{ marginBottom: 24 }}>
            <Col span={6}>
              <Card>
                <Statistic
                  title="Vulnerabilities"
                  value={result.vulnerabilities.length}
                  prefix={<BugOutlined />}
                  valueStyle={{ color: result.vulnerabilities.length > 0 ? '#ff4d4f' : '#52c41a' }}
                />
              </Card>
            </Col>
            <Col span={6}>
              <Card>
                <Statistic
                  title="Fixes Generated"
                  value={result.fixes.length}
                  prefix={<CheckCircleOutlined />}
                />
              </Card>
            </Col>
            <Col span={6}>
              <Card>
                <Statistic
                  title="Fix Pass Rate"
                  value={result.fixes.length > 0
                    ? Math.round(result.fixes.filter(f => f.verification_passed).length / result.fixes.length * 100)
                    : 0}
                  suffix="%"
                  prefix={<CheckCircleOutlined />}
                />
              </Card>
            </Col>
            <Col span={6}>
              <Card>
                <Statistic
                  title="Time"
                  value={result.execution_time_seconds.toFixed(1)}
                  suffix="s"
                  prefix={<ClockCircleOutlined />}
                />
              </Card>
            </Col>
          </Row>

          {/* Severity Tags */}
          {Object.keys(severityCounts).length > 0 && (
            <Space style={{ marginBottom: 16 }}>
              <Text strong>Severity: </Text>
              {severityCounts.critical && <Tag color="red">Critical: {severityCounts.critical}</Tag>}
              {severityCounts.high && <Tag color="orange">High: {severityCounts.high}</Tag>}
              {severityCounts.medium && <Tag color="gold">Medium: {severityCounts.medium}</Tag>}
              {severityCounts.low && <Tag color="green">Low: {severityCounts.low}</Tag>}
            </Space>
          )}

          {/* Audit Summary */}
          {result.summary && (
            <Card
              title={<span><FileTextOutlined /> Audit Summary</span>}
              style={{ marginBottom: 16 }}
              size="small"
            >
              <div className="markdown-body">
                <ReactMarkdown>{result.summary}</ReactMarkdown>
              </div>
            </Card>
          )}

          {/* Vulnerabilities & Fixes */}
          {result.vulnerabilities.length === 0 ? (
            <Card>
              <Empty description="No security vulnerabilities detected">
                {result.summary && (
                  <div className="markdown-body" style={{ marginTop: 16, textAlign: 'left' }}>
                    <ReactMarkdown>{result.summary}</ReactMarkdown>
                  </div>
                )}
              </Empty>
            </Card>
          ) : (
            <Tabs defaultActiveKey="vulnerabilities" items={[
              {
                key: 'vulnerabilities',
                label: <span><BugOutlined /> Vulnerabilities ({result.vulnerabilities.length})</span>,
                children: (
                  <Space direction="vertical" style={{ width: '100%' }} size="middle">
                    {result.vulnerabilities.map((v, i) => (
                      <VulnerabilityCard key={i} vulnerability={v} index={i} />
                    ))}
                  </Space>
                ),
              },
              {
                key: 'fixes',
                label: <span><CheckCircleOutlined /> Fixes ({result.fixes.length})</span>,
                children: (
                  <Space direction="vertical" style={{ width: '100%' }} size="middle">
                    {result.fixes.length > 0 ? result.fixes.map((f, i) => (
                      <FixCard key={i} fix={f} index={i} />
                    )) : (
                      <Empty description="No fixes generated" />
                    )}
                  </Space>
                ),
              },
            ]} />
          )}
        </>
      )}
    </div>
  )
}

export default AuditPage
