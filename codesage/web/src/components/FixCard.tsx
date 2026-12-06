import React from 'react'
import { Card, Tag, Space, Typography, Collapse } from 'antd'
import {
  CheckCircleOutlined, CloseCircleOutlined, CodeOutlined,
  ToolOutlined,
} from '@ant-design/icons'
import ReactMarkdown from 'react-markdown'
import ReactDiffViewer, { DiffMethod } from 'react-diff-viewer-continued'
import { FixItem } from '../api/client'

const { Text } = Typography

interface Props {
  fix: FixItem
  index: number
}

const FixCard: React.FC<Props> = ({ fix: f, index }) => {
  return (
    <Card
      size="small"
      title={
        <Space>
          <ToolOutlined />
          <Tag color="blue">{f.cwe_id}</Tag>
          <Text strong>Fix for {f.function_name}()</Text>
          {f.verification_passed ? (
            <Tag color="success" icon={<CheckCircleOutlined />}>Verified</Tag>
          ) : (
            <Tag color="error" icon={<CloseCircleOutlined />}>Failed</Tag>
          )}
        </Space>
      }
    >
      {f.explanation ? (
        <div className="markdown-body">
          <ReactMarkdown>{f.explanation}</ReactMarkdown>
        </div>
      ) : (
        <Text type="secondary">No explanation provided</Text>
      )}

      <Collapse
        ghost
        size="small"
        items={[
          {
            key: 'original',
            label: <span><CodeOutlined /> Original Code (Vulnerable)</span>,
            children: f.original_code ? (
              <pre className="code-block" style={{ borderLeft: '2px solid #ff4d4f' }}>
                {f.original_code}
              </pre>
            ) : (
              <Text type="secondary">No original code available</Text>
            ),
          },
          {
            key: 'fixed',
            label: <span><CheckCircleOutlined /> Fixed Code (Secure)</span>,
            children: f.fixed_code ? (
              <pre className="code-block" style={{ borderLeft: '2px solid #52c41a' }}>
                {f.fixed_code}
              </pre>
            ) : (
              <Text type="secondary">No fixed code available</Text>
            ),
          },
          ...(f.original_code && f.fixed_code ? [{
            key: 'diff',
            label: <span><CodeOutlined /> Diff</span>,
            children: (
              <div className="diff-viewer">
                <ReactDiffViewer
                  oldValue={f.original_code}
                  newValue={f.fixed_code}
                  splitView={true}
                  compareMethod={DiffMethod.WORDS}
                  useDarkTheme={true}
                  leftTitle="Original (Vulnerable)"
                  rightTitle="Fixed (Secure)"
                />
              </div>
            ),
          }] : []),
        ]}
      />
    </Card>
  )
}

export default FixCard
