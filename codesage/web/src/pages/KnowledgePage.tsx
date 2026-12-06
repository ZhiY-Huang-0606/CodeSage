import React, { useEffect, useState } from 'react'
import {
  Card, Typography, Table, Tag, Space, Spin, Statistic,
  Row, Col, Input, Empty, Result, Button, message,
} from 'antd'
import {
  DatabaseOutlined, BookOutlined, SecurityScanOutlined,
  SearchOutlined,
} from '@ant-design/icons'
import {
  getKnowledgeStats, getHealth, getCweList, getOwaspList,
  CweEntry, OwaspEntry,
} from '../api/client'

const { Title, Paragraph } = Typography

const severityColors: Record<string, string> = {
  Critical: 'red', High: 'orange', Medium: 'gold', Low: 'green',
}

const KnowledgePage: React.FC = () => {
  const [stats, setStats] = useState<any>(null)
  const [cweData, setCweData] = useState<{ cwes: CweEntry[]; total: number } | null>(null)
  const [owaspData, setOwaspData] = useState<{ owasp_top10: OwaspEntry[]; total: number } | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [searchText, setSearchText] = useState('')

  const fetchData = () => {
    setLoading(true)
    setError(null)
    Promise.all([getHealth(), getKnowledgeStats(), getCweList(), getOwaspList()])
      .then(([health, kbStats, cweList, owaspList]) => {
        setStats({ ...health, ...kbStats })
        setCweData(cweList)
        setOwaspData(owaspList)
      })
      .catch(err => {
        console.error(err)
        setError('Failed to load knowledge base data')
        message.error('Failed to load knowledge base data')
      })
      .finally(() => setLoading(false))
  }

  useEffect(() => { fetchData() }, [])

  if (loading) {
    return <Spin tip="Loading knowledge base..." style={{ display: 'block', padding: 50 }} />
  }

  if (error && !cweData) {
    return (
      <Result
        status="warning"
        title="Failed to Load Data"
        subTitle={error}
        extra={<Button type="primary" onClick={fetchData}>Retry</Button>}
      />
    )
  }

  const filteredCwes = (cweData?.cwes || []).filter(cwe => {
    if (!searchText) return true
    const q = searchText.toLowerCase()
    return cwe.cwe_id.toLowerCase().includes(q)
      || cwe.name.toLowerCase().includes(q)
      || cwe.description.toLowerCase().includes(q)
  })

  const cweColumns = [
    {
      title: 'CWE ID',
      dataIndex: 'cwe_id',
      key: 'cwe_id',
      width: 110,
      render: (id: string) => <Tag color="blue">{id}</Tag>,
    },
    {
      title: 'Name',
      dataIndex: 'name',
      key: 'name',
      render: (name: string) => <strong>{name}</strong>,
    },
    {
      title: 'Severity',
      dataIndex: 'severity',
      key: 'severity',
      width: 100,
      render: (severity: string) => (
        <Tag color={severityColors[severity] || 'default'}>{severity}</Tag>
      ),
    },
    {
      title: 'Languages',
      dataIndex: 'common_languages',
      key: 'common_languages',
      width: 200,
      render: (langs: string[]) => (
        <Space size={[0, 4]} wrap>
          {langs.map(l => <Tag key={l}>{l}</Tag>)}
        </Space>
      ),
    },
    {
      title: 'Description',
      dataIndex: 'description',
      key: 'description',
      ellipsis: true,
    },
  ]

  const owaspColumns = [
    {
      title: 'Rank',
      dataIndex: 'rank',
      key: 'rank',
      width: 80,
      render: (rank: string) => <Tag color="gold">{rank}</Tag>,
    },
    {
      title: 'Category',
      dataIndex: 'name',
      key: 'name',
      render: (name: string) => <strong>{name}</strong>,
    },
    {
      title: 'Related CWEs',
      dataIndex: 'cwe_ids',
      key: 'cwe_ids',
      render: (cweIds: string[]) => (
        <Space size={[0, 4]} wrap>
          {cweIds.map(id => <Tag key={id} color="blue">{id}</Tag>)}
        </Space>
      ),
    },
  ]

  return (
    <div>
      <Row gutter={16} style={{ marginBottom: 24 }}>
        <Col span={6}>
          <Card>
            <Statistic
              title="Knowledge Base Documents"
              value={stats?.total_documents || 0}
              prefix={<DatabaseOutlined />}
            />
          </Card>
        </Col>
        <Col span={6}>
          <Card>
            <Statistic
              title="CWE Coverage"
              value={cweData?.total || 0}
              prefix={<SecurityScanOutlined />}
            />
          </Card>
        </Col>
        <Col span={6}>
          <Card>
            <Statistic
              title="OWASP Categories"
              value={owaspData?.total || 0}
              prefix={<BookOutlined />}
            />
          </Card>
        </Col>
        <Col span={6}>
          <Card>
            <Statistic
              title="LLM Backend"
              value={stats?.default_backend || 'anthropic'}
              prefix={<BookOutlined />}
            />
          </Card>
        </Col>
      </Row>

      <Card
        title={<span><SecurityScanOutlined /> OWASP Top 10</span>}
        style={{ marginBottom: 24 }}
      >
        <Table
          dataSource={owaspData?.owasp_top10 || []}
          columns={owaspColumns}
          pagination={false}
          rowKey="rank"
          size="middle"
          locale={{ emptyText: <Empty description="No OWASP data available" /> }}
        />
      </Card>

      <Card title={<span><SecurityScanOutlined /> CWE Knowledge Base</span>}>
        <Paragraph type="secondary" style={{ marginBottom: 16 }}>
          The knowledge base contains structured CWE vulnerability definitions,
          OWASP Top 10 mappings, and fix patterns that the RAG system uses to
          enhance LLM reasoning during security audits.
        </Paragraph>

        <Input.Search
          placeholder="Search CWE by ID, name, or description..."
          allowClear
          onChange={e => setSearchText(e.target.value)}
          style={{ marginBottom: 16, maxWidth: 480 }}
          prefix={<SearchOutlined />}
        />

        <Table
          dataSource={filteredCwes}
          columns={cweColumns}
          pagination={false}
          rowKey="cwe_id"
          size="middle"
          locale={{ emptyText: <Empty description={searchText ? 'No matching CWE found' : 'No CWE data available'} /> }}
        />
      </Card>
    </div>
  )
}

export default KnowledgePage
