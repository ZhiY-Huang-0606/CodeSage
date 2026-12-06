import React, { useState, useEffect } from 'react'
import { Routes, Route, useNavigate, useLocation } from 'react-router-dom'
import {
  Layout, Menu, Typography, Space, theme, ConfigProvider, Switch,
} from 'antd'
import {
  SecurityScanOutlined,
  ApiOutlined,
  BookOutlined,
  SunOutlined,
  MoonOutlined,
} from '@ant-design/icons'
import AuditPage from './pages/AuditPage'
import KnowledgePage from './pages/KnowledgePage'
import ErrorBoundary from './components/ErrorBoundary'
import './App.css'

const { Header, Sider, Content } = Layout
const { Title } = Typography

const THEME_KEY = 'codesage-theme'

const AppInner: React.FC = () => {
  const navigate = useNavigate()
  const location = useLocation()
  const { token } = theme.useToken()

  const currentPage = location.pathname === '/knowledge' ? 'knowledge' : 'audit'

  const menuItems = [
    { key: 'audit', icon: <SecurityScanOutlined />, label: 'Code Audit' },
    { key: 'knowledge', icon: <BookOutlined />, label: 'Knowledge Base' },
  ]

  return (
    <Layout style={{ minHeight: '100vh' }}>
      <Sider width={220} style={{ background: token.colorBgContainer }}>
        <div style={{
          padding: '20px 16px',
          borderBottom: `1px solid ${token.colorBorderSecondary}`,
        }}>
          <Space>
            <SecurityScanOutlined style={{ fontSize: 24, color: token.colorPrimary }} />
            <Title level={4} style={{ margin: 0, color: token.colorPrimary }}>
              CodeSage
            </Title>
          </Space>
        </div>
        <Menu
          mode="inline"
          selectedKeys={[currentPage]}
          onClick={({ key }) => navigate(key === 'knowledge' ? '/knowledge' : '/')}
          items={menuItems}
          style={{ borderRight: 0, marginTop: 8 }}
        />
      </Sider>

      <Layout>
        <Header style={{
          background: token.colorBgContainer,
          padding: '0 24px',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          borderBottom: `1px solid ${token.colorBorderSecondary}`,
        }}>
          <Title level={5} style={{ margin: 0 }}>
            {currentPage === 'audit' ? 'Security Audit Dashboard' : 'Knowledge Base'}
          </Title>
          <Space>
            <ApiOutlined />
            <span style={{ color: token.colorTextSecondary, fontSize: 13 }}>
              LLM-Powered Code Security
            </span>
          </Space>
        </Header>

        <Content style={{
          margin: 24,
          padding: 24,
          background: token.colorBgContainer,
          borderRadius: token.borderRadius,
        }}>
          <Routes>
            <Route path="/" element={<ErrorBoundary><AuditPage /></ErrorBoundary>} />
            <Route path="/knowledge" element={<ErrorBoundary><KnowledgePage /></ErrorBoundary>} />
          </Routes>
        </Content>
      </Layout>
    </Layout>
  )
}

const App: React.FC = () => {
  const [isDark, setIsDark] = useState(() => {
    const saved = localStorage.getItem(THEME_KEY)
    return saved !== null ? saved === 'dark' : true
  })

  useEffect(() => {
    localStorage.setItem(THEME_KEY, isDark ? 'dark' : 'light')
    document.documentElement.dataset.theme = isDark ? 'dark' : 'light'
  }, [isDark])

  return (
    <ConfigProvider
      theme={{
        algorithm: isDark ? theme.darkAlgorithm : theme.defaultAlgorithm,
        token: {
          colorPrimary: '#1890ff',
          borderRadius: 6,
        },
      }}
    >
      <div>
        <div style={{
          position: 'fixed',
          top: 12,
          right: 24,
          zIndex: 1000,
          display: 'flex',
          alignItems: 'center',
          gap: 8,
        }}>
          {isDark ? <MoonOutlined style={{ color: '#fff' }} /> : <SunOutlined style={{ color: '#faad14' }} />}
          <Switch
            checked={isDark}
            onChange={setIsDark}
            checkedChildren="Dark"
            unCheckedChildren="Light"
          />
        </div>
        <AppInner />
      </div>
    </ConfigProvider>
  )
}

export default App
