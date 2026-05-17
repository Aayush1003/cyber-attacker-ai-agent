import React, { useState, useEffect, useRef } from 'react';

export default function App() {
  // Navigation & Filtering State
  const [activeTab, setActiveTab] = useState('processes');
  const [currentFilter, setCurrentFilter] = useState('all');
  const [currentNetFilter, setCurrentNetFilter] = useState('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [netSearchQuery, setNetSearchQuery] = useState('');

  // Bug Hunter / Vuln Scanner State
  const [vulnType, setVulnType] = useState('sast'); // 'sast' or 'url'
  const [vulnPathInput, setVulnPathInput] = useState('');
  const [vulnUrlInput, setVulnUrlInput] = useState('');
  const [vulnLoading, setVulnLoading] = useState(false);
  const [vulnResults, setVulnResults] = useState(null);

  // Security & Scan Data State
  const [scanData, setScanData] = useState({
    processes: null,
    network: null,
    services: null,
    startup: null,
    system: null
  });
  const [loading, setLoading] = useState(false);
  const [shieldActive, setShieldActive] = useState(false);
  const [blocklist, setBlocklist] = useState([]);
  const [shieldEvents, setShieldEvents] = useState([]);
  
  // Interactive UI State
  const [blocklistInput, setBlocklistInput] = useState('');
  const [killPortInput, setKillPortInput] = useState('');
  const [killPidInput, setKillPidInput] = useState('');
  const [isShuttingDown, setIsShuttingDown] = useState(false);
  const [notifications, setNotifications] = useState([]);
  const previousEventsCount = useRef(0);

  // Load initial configurations
  useEffect(() => {
    fetchShieldStatus();
    loadBlocklist();
    loadShieldEvents(true); // Silence toast alert on initial load
    
    // Auto-scan on load to present a premium dashboard
    runFullScan();

    // Setup periodic polling for auto-kill events logs (real-time threat monitoring)
    const interval = setInterval(() => {
      loadShieldEvents(false);
    }, 4000);

    return () => clearInterval(interval);
  }, []);

  // API Call: Fetch active watchdog shield status
  const fetchShieldStatus = async () => {
    try {
      const res = await fetch('/api/shield/status');
      const data = await res.json();
      if (data.status === 'success') {
        setShieldActive(data.active);
      }
    } catch (err) {
      console.error('Error fetching shield status:', err);
    }
  };

  // API Call: Load blocklist
  const loadBlocklist = async () => {
    try {
      const res = await fetch('/api/shield/blocklist');
      const data = await res.json();
      if (data.status === 'success') {
        setBlocklist(data.blocklist || []);
      }
    } catch (err) {
      console.error('Error loading blocklist:', err);
    }
  };

  // API Call: Load auto-terminated threat events
  const loadShieldEvents = async (silenceAlerts = false) => {
    try {
      const res = await fetch('/api/shield/events');
      const data = await res.json();
      if (data.status === 'success') {
        const newEvents = data.events || [];
        setShieldEvents(newEvents);
        
        // If a new event is detected, alert the user with a critical notification
        if (!silenceAlerts && newEvents.length > previousEventsCount.current) {
          const latestEvent = newEvents[0];
          showNotification(
            `🚨 SHIELD AUTO-KILLED: '${latestEvent.name}' (PID ${latestEvent.pid})`,
            'error'
          );
        }
        previousEventsCount.current = newEvents.length;
      }
    } catch (err) {
      console.error('Error loading shield events:', err);
    }
  };

  // API Call: Toggle Shield status
  const handleToggleShield = async (checked) => {
    try {
      const res = await fetch('/api/shield/status', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ active: checked })
      });
      const data = await res.json();
      if (data.status === 'success') {
        setShieldActive(checked);
        showNotification(
          `Watchdog Shield ${checked ? 'ENABLED & ENFORCING' : 'DISABLED'}`,
          checked ? 'success' : 'info'
        );
        loadShieldEvents(true);
      }
    } catch (err) {
      console.error('Error toggling shield:', err);
      showNotification('Failed to toggle active watchdog protection', 'error');
    }
  };

  // API Call: Add name to blocklist
  const handleAddToBlocklist = async (e) => {
    e.preventDefault();
    const name = blocklistInput.trim();
    if (!name) return;

    try {
      const res = await fetch('/api/shield/blocklist', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name })
      });
      const data = await res.json();
      if (data.status === 'success') {
        setBlocklistInput('');
        setBlocklist(data.blocklist || []);
        showNotification(`Added '${name}' to active shield blocklist`, 'success');
      } else {
        showNotification(data.message, 'error');
      }
    } catch (err) {
      console.error('Error adding to blocklist:', err);
      showNotification('Network error adding to blocklist', 'error');
    }
  };

  // API Call: Remove name from blocklist
  const handleRemoveFromBlocklist = async (name) => {
    try {
      const res = await fetch('/api/shield/blocklist', {
        method: 'DELETE',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name })
      });
      const data = await res.json();
      if (data.status === 'success') {
        setBlocklist(data.blocklist || []);
        showNotification(`Removed '${name}' from blocklist`, 'success');
      } else {
        showNotification(data.message, 'error');
      }
    } catch (err) {
      console.error('Error removing from blocklist:', err);
      showNotification('Network error removing from blocklist', 'error');
    }
  };

  // API Call: Kill Process by TCP Port Number
  const handleKillPort = async (e) => {
    e.preventDefault();
    const port = killPortInput.trim();
    if (!port || isNaN(port)) {
      showNotification('Please specify a valid numeric port number', 'error');
      return;
    }

    if (!window.confirm(`Are you sure you want to terminate any active process holding port ${port}?`)) {
      return;
    }

    try {
      const res = await fetch('/api/port/kill', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ port })
      });
      const data = await res.json();
      if (data.status === 'success') {
        setKillPortInput('');
        showNotification(data.message, 'success');
        runFullScan();
      } else {
        showNotification(data.message, 'error');
      }
    } catch (err) {
      console.error('Error killing port:', err);
      showNotification('Network error terminating port process', 'error');
    }
  };

  // API Call: Kill Process by Direct PID
  const handleKillCustomPid = async (e) => {
    e.preventDefault();
    const pid = killPidInput.trim();
    if (!pid || isNaN(pid)) {
      showNotification('Please specify a valid numeric PID', 'error');
      return;
    }

    try {
      const res = await fetch('/api/process/kill', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ pid: parseInt(pid) })
      });
      const data = await res.json();
      if (data.status === 'success') {
        setKillPidInput('');
        showNotification(`Successfully killed PID: ${pid}`, 'success');
        runFullScan();
      } else {
        showNotification(data.message || `Failed to kill PID ${pid}`, 'error');
      }
    } catch (err) {
      console.error('Error killing PID:', err);
      showNotification('Network error terminating PID', 'error');
    }
  };

  // API Call: Shut Down the Server Safe-exit
  const handleShutdownServer = async () => {
    if (!window.confirm('🚨 WARNING: This will terminate the entire CyberShield server session instantly. Proceed?')) {
      return;
    }

    setIsShuttingDown(true);
    showNotification('Terminating server session in 1 second. Goodbye!', 'error');

    try {
      await fetch('/api/server/shutdown', { method: 'POST' });
    } catch (err) {
      // Ignored since server halts immediately, resulting in request abort
    }
  };

  // API Call: Run Deep System Scan
  const runFullScan = async () => {
    setLoading(true);
    showNotification('Starting deep system-wide threat scan...', 'info');
    try {
      // Run parallel fetches for maximum responsive performance
      const [procRes, netRes, svcRes, startRes, sysRes] = await Promise.allSettled([
        fetch('/api/scan/processes').then(r => r.json()),
        fetch('/api/scan/network').then(r => r.json()),
        fetch('/api/scan/services').then(r => r.json()),
        fetch('/api/scan/startup').then(r => r.json()),
        fetch('/api/system/info').then(r => r.json()),
      ]);

      const updatedData = { ...scanData };
      if (procRes.status === 'fulfilled' && procRes.value.status === 'success') {
        updatedData.processes = procRes.value.data;
      }
      if (netRes.status === 'fulfilled' && netRes.value.status === 'success') {
        updatedData.network = netRes.value.data;
      }
      if (svcRes.status === 'fulfilled' && svcRes.value.status === 'success') {
        updatedData.services = svcRes.value.data;
      }
      if (startRes.status === 'fulfilled' && startRes.value.status === 'success') {
        updatedData.startup = startRes.value.data;
      }
      if (sysRes.status === 'fulfilled' && sysRes.value.status === 'success') {
        updatedData.system = sysRes.value.data;
      }

      setScanData(updatedData);
      showNotification('Deep Scan completed. System analysis updated.', 'success');
    } catch (err) {
      console.error('Scan failed:', err);
      showNotification('Scan encountered unexpected failure', 'error');
    } finally {
      setLoading(false);
    }
  };

  // API Call: Terminate running process manually
  const handleTerminateProcess = async (pid, name) => {
    if (!window.confirm(`Terminate process '${name}' (PID: ${pid})?`)) {
      return;
    }

    try {
      const res = await fetch('/api/process/kill', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ pid })
      });
      const data = await res.json();
      if (data.status === 'success') {
        showNotification(`Successfully killed process: ${name}`, 'success');
        runFullScan();
      } else {
        showNotification(`Kill failed: ${data.message}`, 'error');
      }
    } catch (err) {
      console.error('Failed to kill process:', err);
      showNotification('Failed to execute process termination command', 'error');
    }
  };

  // API Call: Clear watchdog auto-kill events log
  const handleClearEvents = async () => {
    try {
      const res = await fetch('/api/shield/events', { method: 'POST' });
      const data = await res.json();
      if (data.status === 'success') {
        setShieldEvents([]);
        previousEventsCount.current = 0;
        showNotification('Watchdog incident logs cleared', 'success');
      }
    } catch (err) {
      console.error('Error clearing logs:', err);
    }
  };

  // API Call: Run Vulnerability / Bug Bounty Scan
  const runVulnerabilityScan = async (e) => {
    e.preventDefault();
    const payload = {};
    if (vulnType === 'sast') {
      if (!vulnPathInput.trim()) {
        showNotification('Please specify a valid source directory path', 'error');
        return;
      }
      payload.target_path = vulnPathInput.trim();
    } else {
      if (!vulnUrlInput.trim()) {
        showNotification('Please specify a target website URL', 'error');
        return;
      }
      payload.target_url = vulnUrlInput.trim();
    }

    setVulnLoading(true);
    setVulnResults(null);
    showNotification(`Auditing ${vulnType === 'sast' ? 'directory files' : 'domain headers'} for vulnerabilities...`, 'info');

    try {
      const res = await fetch('/api/vuln/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      const data = await res.json();
      if (data.status === 'success') {
        setVulnResults({
          summary: data.summary,
          findings: data.findings
        });
        
        if (data.summary.total > 0) {
          showNotification(`Scan done! Detected ${data.summary.total} vulnerabilities in target.`, 'error');
        } else {
          showNotification('Target successfully audited. Zero security threats detected! 🎉', 'success');
        }
      } else {
        showNotification(data.message, 'error');
      }
    } catch (err) {
      console.error('Vulnerability scan failed:', err);
      showNotification('Vulnerability auditor failed to process request', 'error');
    } finally {
      setVulnLoading(false);
    }
  };

  // Notification Engine Helper
  const showNotification = (message, type = 'info') => {
    const id = Date.now() + Math.random().toString(36).substr(2, 5);
    const newNotif = { id, message, type };
    setNotifications(prev => [...prev, newNotif]);
    setTimeout(() => {
      setNotifications(prev => prev.filter(n => n.id !== id));
    }, 4500);
  };

  // Helper: Get threat details
  const getThreatSummary = () => {
    const p = scanData.processes;
    if (!p) return { score: 0, level: 'safe', showBanner: false, details: '' };

    const score = p.summary.critical_count * 30 + p.summary.high_risk_count * 15 +
                  p.summary.suspicious_count * 20 + p.summary.hidden_count * 40;
    
    const showBanner = p.summary.ai_agents_count > 0 || p.summary.hidden_count > 0 || p.summary.suspicious_count > 0;
    const parts = [];
    if (p.summary.ai_agents_count > 0) parts.push(`${p.summary.ai_agents_count} AI agent(s)`);
    if (p.summary.hidden_count > 0) parts.push(`${p.summary.hidden_count} hidden process(es)`);
    if (p.summary.suspicious_count > 0) parts.push(`${p.summary.suspicious_count} suspicious process(es)`);

    let level = 'safe';
    if (score > 50) level = 'danger';
    else if (score > 20) level = 'warning';

    return {
      score,
      level,
      showBanner,
      details: `Found: ${parts.join(', ')}`
    };
  };

  const threat = getThreatSummary();

  // Filters for Process Table
  const filteredProcesses = (scanData.processes?.processes || []).filter(p => {
    const name = (p.name || '').toLowerCase();
    const query = searchQuery.toLowerCase();
    const matchesSearch = query === '' || name.includes(query) || p.pid.toString().includes(query) || (p.exe_path || '').toLowerCase().includes(query);
    
    if (!matchesSearch) return false;
    if (currentFilter === 'critical') return p.risk_level === 'critical';
    if (currentFilter === 'high') return p.risk_level === 'high';
    if (currentFilter === 'ai_agent') return p.category === 'ai_agent';
    if (currentFilter === 'hidden') return p.hidden === true;
    return true;
  });

  // Filters for Network Table
  const filteredConnections = (scanData.network?.connections || []).filter(c => {
    const pName = (c.process_name || '').toLowerCase();
    const rAddr = (c.remote_addr || '').toLowerCase();
    const query = netSearchQuery.toLowerCase();
    const matchesSearch = query === '' || pName.includes(query) || c.pid.toString().includes(query) || rAddr.includes(query) || (c.hostname || '').toLowerCase().includes(query);

    if (!matchesSearch) return false;
    if (currentNetFilter === 'established') return c.status === 'ESTABLISHED';
    if (currentNetFilter === 'ai') return c.is_ai_connection === true;
    if (currentNetFilter === 'suspicious') return ['critical', 'high'].includes(c.risk_level);
    return true;
  });

  return (
    <div id="root">
      {/* Toast Notifications */}
      <div style={{ position: 'fixed', bottom: '20px', right: '20px', zIndex: 99999, display: 'flex', flexDirection: 'column', gap: '10px' }}>
        {notifications.map(n => (
          <div
            key={n.id}
            style={{
              padding: '12px 24px',
              borderRadius: '8px',
              fontSize: '0.85rem',
              fontWeight: '600',
              fontFamily: 'Inter, sans-serif',
              boxShadow: '0 10px 30px rgba(0,0,0,0.5)',
              background: n.type === 'success' ? 'rgba(16, 185, 129, 0.95)' : n.type === 'error' ? 'rgba(239, 68, 68, 0.95)' : 'rgba(59, 130, 246, 0.95)',
              color: '#ffffff',
              border: `1px solid ${n.type === 'success' ? 'rgba(16, 185, 129, 0.3)' : n.type === 'error' ? 'rgba(239, 68, 68, 0.3)' : 'rgba(59, 130, 246, 0.3)'}`,
              animation: 'slideIn 0.3s ease',
              transition: 'all 0.3s ease'
            }}
          >
            {n.message}
          </div>
        ))}
      </div>

      {/* Header */}
      <header className="header">
        <div className="header-inner">
          <div className="logo">
            <div className="logo-icon">🛡️</div>
            CyberShield
          </div>
          <div className="header-actions">
            {/* Proactive Guard Switch */}
            <div className="shield-control">
              <label className="switch-container">
                <input
                  type="checkbox"
                  id="shieldToggle"
                  checked={shieldActive}
                  onChange={(e) => handleToggleShield(e.target.checked)}
                />
                <span className="slider"></span>
              </label>
              <span className="shield-label">
                Active Shield {shieldActive ? '🔒' : '🔓'}
              </span>
            </div>
            
            <div 
              className="status-badge" 
              style={{
                borderColor: shieldActive ? 'rgba(16, 185, 129, 0.3)' : 'rgba(245, 158, 11, 0.3)',
                color: shieldActive ? 'var(--accent-green)' : 'var(--accent-orange)',
                background: shieldActive ? 'rgba(16, 185, 129, 0.05)' : 'rgba(245, 158, 11, 0.05)'
              }}
            >
              <div 
                className="status-dot" 
                style={{ background: shieldActive ? 'var(--accent-green)' : 'var(--accent-orange)' }}
              ></div>
              <span>{shieldActive ? 'Protected' : 'Scanner Active'}</span>
            </div>

            <button 
              className={`btn btn-primary ${loading ? 'scanning' : ''}`}
              id="scanBtn" 
              onClick={runFullScan}
            >
              <span>⚡</span> <span>{loading ? 'Analyzing...' : 'Deep Threat Scan'}</span>
            </button>
          </div>
        </div>
      </header>

      {/* Main Dashboard */}
      <main className="main">
        {/* Threat Alert Banner */}
        {threat.showBanner && (
          <div className="threat-banner" id="threatBanner">
            <div className="icon">🚨</div>
            <div className="info">
              <h3 id="threatTitle">Stealth Threat Vectors Detected</h3>
              <p id="threatDesc">{threat.details}</p>
            </div>
            <div className="risk-badge critical" style={{ fontSize: '0.75rem', padding: '6px 12px' }}>
              CRITICAL ACTION REQUIRED
            </div>
          </div>
        )}

        {/* Stats Summary Cards */}
        <div className="stats-grid" id="statsGrid">
          <div className="stat-card">
            <div className="stat-label">Total Processes</div>
            <div className="stat-value info">{scanData.processes?.summary.total || '—'}</div>
            <div className="stat-sub">Enumerated memory spaces</div>
          </div>
          <div className="stat-card">
            <div className="stat-label">AI Agents Running</div>
            <div className="stat-value danger">{scanData.processes?.summary.ai_agents_count ?? '—'}</div>
            <div className="stat-sub">Stealth AI background instances</div>
          </div>
          <div className="stat-card">
            <div className="stat-label">Hidden Processes</div>
            <div className="stat-value danger">{scanData.processes?.summary.hidden_count ?? '—'}</div>
            <div className="stat-sub">Stealth (Missing from Task Manager)</div>
          </div>
          <div className="stat-card">
            <div className="stat-label">Suspicious Signatures</div>
            <div className="stat-value warning">{scanData.processes?.summary.suspicious_count ?? '—'}</div>
            <div className="stat-sub">Flagged activity scripts</div>
          </div>
          <div className="stat-card">
            <div className="stat-label">Network Ports</div>
            <div className="stat-value info">{scanData.network?.summary.total || '—'}</div>
            <div className="stat-sub">Active connections</div>
          </div>
          <div className="stat-card">
            <div className="stat-label">Threat Level Score</div>
            <div className={`stat-value ${threat.level}`}>{threat.score}</div>
            <div className="stat-sub">Calculated system vulnerability</div>
          </div>
        </div>

        {/* Dynamic Navigation Tabs */}
        <div className="tabs">
          <button 
            className={`tab ${activeTab === 'processes' ? 'active' : ''}`}
            onClick={() => setActiveTab('processes')}
          >
            🔍 Processes
            {scanData.processes && (scanData.processes.summary.critical_count + scanData.processes.summary.high_risk_count) > 0 && (
              <span className="tab-badge">
                {scanData.processes.summary.critical_count + scanData.processes.summary.high_risk_count}
              </span>
            )}
          </button>
          
          <button 
            className={`tab ${activeTab === 'ai-agents' ? 'active' : ''}`}
            onClick={() => setActiveTab('ai-agents')}
          >
            🤖 AI Agents
            {scanData.processes?.summary.ai_agents_count > 0 && (
              <span className="tab-badge" style={{ background: 'var(--accent-pink)' }}>
                {scanData.processes.summary.ai_agents_count}
              </span>
            )}
          </button>

          <button 
            className={`tab ${activeTab === 'shield' ? 'active' : ''}`}
            onClick={() => setActiveTab('shield')}
          >
            🛡️ Proactive Shield
            {shieldActive && (
              <span className="tab-badge" style={{ background: 'var(--accent-green)' }}>ON</span>
            )}
          </button>

          {/* NEW: BUG HUNTER TAB */}
          <button 
            className={`tab ${activeTab === 'bug-hunter' ? 'active' : ''}`}
            onClick={() => {
              setActiveTab('bug-hunter');
              // Automatically pre-fill the workspace path to delight the user
              if (!vulnPathInput) {
                setVulnPathInput('c:\\Users\\Dell\\Desktop\\github-repo\\hack\\cyber-attacker-ai-agent');
              }
            }}
          >
            🎯 Bug Hunter
          </button>

          <button 
            className={`tab ${activeTab === 'network' ? 'active' : ''}`}
            onClick={() => setActiveTab('network')}
          >
            🌐 Network Connections
            {scanData.network?.summary.suspicious_count > 0 && (
              <span className="tab-badge">{scanData.network.summary.suspicious_count}</span>
            )}
          </button>

          <button 
            className={`tab ${activeTab === 'services' ? 'active' : ''}`}
            onClick={() => setActiveTab('services')}
          >
            ⚙️ Services & AutoRun
          </button>

          <button 
            className={`tab ${activeTab === 'system' ? 'active' : ''}`}
            onClick={() => setActiveTab('system')}
          >
            💻 System Health
          </button>

          <button 
            className={`tab ${activeTab === 'defense-guide' ? 'active' : ''}`}
            onClick={() => setActiveTab('defense-guide')}
          >
            📚 Defense Guide
          </button>
        </div>

        {/* TAB PANEL: PROCESSES */}
        {activeTab === 'processes' && (
          <div className="tab-panel active">
            <div className="card">
              <div className="card-header">
                <div className="card-title">🔍 System Running Process Space</div>
                <div style={{ color: 'var(--text-muted)', fontSize: '0.8rem' }}>
                  {filteredProcesses.length} matches of {scanData.processes?.processes?.length || 0} enumerated
                </div>
              </div>
              <div className="filter-bar">
                <input 
                  className="filter-input" 
                  placeholder="Search processes by Name, PID or Path..." 
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                />
                <button 
                  className={`filter-chip ${currentFilter === 'all' ? 'active' : ''}`} 
                  onClick={() => setCurrentFilter('all')}
                >
                  All
                </button>
                <button 
                  className={`filter-chip ${currentFilter === 'critical' ? 'active' : ''}`} 
                  onClick={() => setCurrentFilter('critical')}
                >
                  🔴 Critical Threats
                </button>
                <button 
                  className={`filter-chip ${currentFilter === 'high' ? 'active' : ''}`} 
                  onClick={() => setCurrentFilter('high')}
                >
                  🟠 High Risk
                </button>
                <button 
                  className={`filter-chip ${currentFilter === 'ai_agent' ? 'active' : ''}`} 
                  onClick={() => setCurrentFilter('ai_agent')}
                >
                  🤖 AI Assistant Instances
                </button>
                <button 
                  className={`filter-chip ${currentFilter === 'hidden' ? 'active' : ''}`} 
                  onClick={() => setCurrentFilter('hidden')}
                >
                  👻 Hidden Processes
                </button>
              </div>
              <div className="card-body table-scroll">
                {filteredProcesses.length === 0 ? (
                  <div className="empty-state">
                    <div className="icon">🔍</div>
                    <h3>No processes match current filters</h3>
                    <p>Try running a new Deep Scan or modifying your filters</p>
                  </div>
                ) : (
                  <table className="process-table">
                    <thead>
                      <tr>
                        <th>PID</th>
                        <th>Process Name</th>
                        <th>Risk Score</th>
                        <th>CPU %</th>
                        <th>RAM %</th>
                        <th>Status</th>
                        <th>Tags</th>
                        <th>Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredProcesses.map(p => (
                        <tr key={`${p.pid}-${p.name}`} className={`risk-${p.risk_level}`}>
                          <td>{p.pid}</td>
                          <td title={p.exe_path}>{p.name}</td>
                          <td>
                            <span className={`risk-badge ${p.risk_level}`}>{p.risk_level}</span>
                          </td>
                          <td style={{ fontFamily: 'JetBrains Mono' }}>{p.cpu_percent.toFixed(1)}%</td>
                          <td style={{ fontFamily: 'JetBrains Mono' }}>{p.memory_percent.toFixed(1)}%</td>
                          <td>{p.status}</td>
                          <td>
                            <div style={{ display: 'flex', gap: '4px', flexWrap: 'wrap' }}>
                              {p.is_ai_agent && (
                                <span className="ai-badge">🤖 {p.ai_info?.name || 'AI Agent'}</span>
                              )}
                              {p.hidden && (
                                <span className="hidden-badge">👻 HIDDEN</span>
                              )}
                              {!p.is_ai_agent && !p.hidden && '—'}
                            </div>
                          </td>
                          <td>
                            <button 
                              className="btn-kill"
                              onClick={() => handleTerminateProcess(p.pid, p.name)}
                            >
                              🎯 Kill
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            </div>
          </div>
        )}

        {/* TAB PANEL: AI AGENTS */}
        {activeTab === 'ai-agents' && (
          <div className="tab-panel active">
            <div className="card">
              <div className="card-header">
                <div className="card-title">🤖 Active AI Assistant & Automation Agents</div>
              </div>
              <div className="card-body">
                {(!scanData.processes?.ai_agents || scanData.processes.ai_agents.length === 0) ? (
                  <div className="empty-state">
                    <div className="icon">✅</div>
                    <h3>No Stealth AI Agents Detected</h3>
                    <p>All recognized agent signatures (ChatGPT, Claude, Cursor, Ollama) are inactive.</p>
                  </div>
                ) : (
                  <table className="process-table">
                    <thead>
                      <tr>
                        <th>PID</th>
                        <th>Identified Agent</th>
                        <th>Vendor Developer</th>
                        <th>Operating Command</th>
                        <th>Risk Assessment</th>
                        <th>Executable File Directory</th>
                        <th>Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {scanData.processes.ai_agents.map(a => (
                        <tr key={a.pid} className={`risk-${a.risk_level}`}>
                          <td>{a.pid}</td>
                          <td>
                            <span className="ai-badge" style={{ fontSize: '0.8rem' }}>
                              🤖 {a.ai_info?.name || a.name}
                            </span>
                          </td>
                          <td>{a.ai_info?.vendor || 'Open-Source / Unknown'}</td>
                          <td>{a.name}</td>
                          <td>
                            <span className={`risk-badge ${a.risk_level}`}>{a.risk_level}</span>
                          </td>
                          <td title={a.exe_path} style={{ fontSize: '0.75rem', fontFamily: 'JetBrains Mono' }}>
                            {a.exe_path && a.exe_path.length > 55 ? `...${a.exe_path.slice(-55)}` : (a.exe_path || 'N/A')}
                          </td>
                          <td>
                            <button 
                              className="btn-kill"
                              onClick={() => handleTerminateProcess(a.pid, a.name)}
                            >
                              🎯 Kill Agent
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            </div>
          </div>
        )}

        {/* TAB PANEL: PROACTIVE SHIELD */}
        {activeTab === 'shield' && (
          <div className="tab-panel active">
            <div className="shield-grid">
              {/* Blocklist Card */}
              <div className="card">
                <div className="card-header">
                  <div className="card-title">🚫 Watchdog Blocklist Manager</div>
                </div>
                <div className="card-body" style={{ padding: '1.5rem' }}>
                  <p style={{ color: 'var(--text-secondary)', fontSize: '0.85rem', marginBottom: '1rem' }}>
                    Type the name of any process or scraper script (e.g. <code>spybot.exe</code> or <code>xmrig</code>) to automatically block its execution instantly.
                  </p>
                  <form onSubmit={handleAddToBlocklist} className="blocklist-editor" style={{ display: 'flex', gap: '10px', marginBottom: '1.5rem' }}>
                    <input 
                      className="filter-input" 
                      placeholder="e.g. keylogger.exe, mining-script.exe" 
                      value={blocklistInput}
                      onChange={(e) => setBlocklistInput(e.target.value)}
                      style={{ margin: 0 }}
                    />
                    <button type="submit" className="btn btn-primary" style={{ padding: '10px 16px', whiteSpace: 'nowrap' }}>
                      <span>➕</span> Block Process
                    </button>
                  </form>
                  
                  <div id="blocklistContainer" style={{ maxHeight: '300px', overflowY: 'auto' }}>
                    {blocklist.length === 0 ? (
                      <div className="empty-state" style={{ padding: '2rem' }}>
                        <p>Your custom blocklist is empty.</p>
                      </div>
                    ) : (
                      blocklist.map(name => (
                        <div key={name} className="blocklist-item">
                          <span>{name}</span>
                          <button 
                            className="btn-icon" 
                            onClick={() => handleRemoveFromBlocklist(name)}
                            title="Unlock process execution"
                          >
                            ❌
                          </button>
                        </div>
                      ))
                    )}
                  </div>
                </div>
              </div>

              {/* Event Logs Card */}
              <div className="card">
                <div className="card-header">
                  <div className="card-title">🛡️ Auto-Terminated Threats Audit Log</div>
                  <button className="filter-chip" onClick={handleClearEvents} style={{ margin: 0, fontSize: '0.7rem' }}>
                    Clear Shield History
                  </button>
                </div>
                <div className="card-body table-scroll" style={{ maxHeight: '390px' }}>
                  {shieldEvents.length === 0 ? (
                    <div className="empty-state">
                      <div className="icon">🛡️</div>
                      <h3>{shieldActive ? 'Watchdog Active & Enforcing' : 'Proactive Shield is Passive'}</h3>
                      <p>{shieldActive ? 'System secure. No prohibited processes launched yet.' : 'Toggle "Active Shield" in the header to safeguard memory space.'}</p>
                    </div>
                  ) : (
                    shieldEvents.map((ev, index) => (
                      <div key={index} className="event-item">
                        <div className="event-header">
                          <span className="event-time">{ev.timestamp}</span>
                          <span className="risk-badge critical" style={{ padding: '2px 8px', fontSize: '0.65rem' }}>
                            {ev.status}
                          </span>
                        </div>
                        <div className="event-details">
                          Auto-terminated process: <span style={{ color: 'var(--accent-red)', fontWeight: 700 }}>{ev.name}</span> (PID {ev.pid})
                        </div>
                        <div className="event-msg">{ev.message}</div>
                      </div>
                    ))
                  )}
                </div>
              </div>
            </div>

            {/* NEW: PORT & PID TERMINATOR & SELF-DESTRUCT SECTION */}
            <div className="shield-grid" style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: '16px', marginTop: '20px' }}>
              
              {/* Port & PID Killer Card */}
              <div className="card">
                <div className="card-header">
                  <div className="card-title">🔌 Active Port & PID Neutralizer</div>
                </div>
                <div className="card-body" style={{ padding: '1.5rem' }}>
                  <p style={{ color: 'var(--text-secondary)', fontSize: '0.85rem', marginBottom: '1.2rem' }}>
                    Quickly terminate rogue background processes using specific TCP network ports or custom PID handles.
                  </p>
                  
                  {/* Port Form */}
                  <form onSubmit={handleKillPort} style={{ display: 'flex', gap: '10px', marginBottom: '1rem' }}>
                    <input 
                      className="filter-input" 
                      type="number"
                      placeholder="e.g. Port 5173, 8080" 
                      value={killPortInput}
                      onChange={(e) => setKillPortInput(e.target.value)}
                      style={{ margin: 0 }}
                    />
                    <button type="submit" className="btn btn-primary" style={{ padding: '10px 14px', background: 'var(--accent-pink)', borderColor: 'var(--accent-pink)', whiteSpace: 'nowrap' }}>
                      ⚡ Clear Port
                    </button>
                  </form>

                  {/* PID Form */}
                  <form onSubmit={handleKillCustomPid} style={{ display: 'flex', gap: '10px' }}>
                    <input 
                      className="filter-input" 
                      type="number"
                      placeholder="e.g. PID 9820, 1024" 
                      value={killPidInput}
                      onChange={(e) => setKillPidInput(e.target.value)}
                      style={{ margin: 0 }}
                    />
                    <button type="submit" className="btn btn-primary" style={{ padding: '10px 14px', background: 'var(--accent-orange)', borderColor: 'var(--accent-orange)', whiteSpace: 'nowrap' }}>
                      🎯 Kill PID
                    </button>
                  </form>
                </div>
              </div>

              {/* Server Self-Destruct Card */}
              <div className="card" style={{ border: '1px solid rgba(239, 68, 68, 0.25)' }}>
                <div className="card-header" style={{ borderBottom: '1px solid rgba(239, 68, 68, 0.15)' }}>
                  <div className="card-title" style={{ color: 'var(--accent-red)' }}>⚠️ Administrative Console Operations</div>
                </div>
                <div className="card-body" style={{ padding: '1.5rem', display: 'flex', flexDirection: 'column', justifyContent: 'space-between' }}>
                  <p style={{ color: 'var(--text-secondary)', fontSize: '0.85rem', marginBottom: '1rem' }}>
                    Click below to terminate and close the background Flask server daemon. This immediately kills local port 5000 listeners.
                  </p>
                  
                  {isShuttingDown ? (
                    <div style={{ padding: '12px', background: 'rgba(239, 68, 68, 0.1)', color: 'var(--accent-red)', borderRadius: '8px', textAlign: 'center', fontSize: '0.82rem', fontWeight: 'bold' }}>
                      🚨 SERVER SHUTTING DOWN... CLOSE THIS BROWSER TAB
                    </div>
                  ) : (
                    <button 
                      onClick={handleShutdownServer} 
                      className="btn" 
                      style={{ 
                        width: '100%', 
                        background: 'linear-gradient(135deg, #ef4444 0%, #b91c1c 100%)', 
                        color: 'white', 
                        border: 'none', 
                        padding: '12px', 
                        borderRadius: '8px', 
                        fontWeight: 'bold', 
                        cursor: 'pointer',
                        boxShadow: '0 4px 15px rgba(239, 68, 68, 0.3)'
                      }}
                    >
                      🛑 Shut Down Server Session
                    </button>
                  )}
                </div>
              </div>

            </div>
          </div>
        )}

        {/* TAB PANEL: BUG HUNTER */}
        {activeTab === 'bug-hunter' && (
          <div className="tab-panel active">
            <div className="shield-grid">
              
              {/* Vulnerability Auditor Target Config */}
              <div className="card">
                <div className="card-header">
                  <div className="card-title">🎯 Bug Bounty & Vulnerability Auditor</div>
                </div>
                <div className="card-body" style={{ padding: '1.5rem' }}>
                  <p style={{ color: 'var(--text-secondary)', fontSize: '0.85rem', marginBottom: '1.5rem' }}>
                    Audit custom software systems or live web apps to identify exploits (SQL Injection, hardcoded tokens, SSRF, dynamic script execution, and clickjacking risks) to protect society!
                  </p>
                  
                  {/* Selector Toggle */}
                  <div style={{ display: 'flex', gap: '5px', background: 'var(--bg-primary)', padding: '4px', borderRadius: '8px', border: '1px solid var(--border)', marginBottom: '1.5rem' }}>
                    <button 
                      type="button"
                      style={{
                        flex: 1, padding: '8px 12px', borderRadius: '6px', border: 'none', cursor: 'pointer',
                        fontSize: '0.78rem', fontWeight: 600,
                        background: vulnType === 'sast' ? 'var(--bg-card)' : 'transparent',
                        color: vulnType === 'sast' ? 'var(--accent-cyan)' : 'var(--text-secondary)',
                        boxShadow: vulnType === 'sast' ? '0 2px 8px rgba(0,0,0,0.3)' : 'none',
                        transition: 'all 0.2s'
                      }}
                      onClick={() => setVulnType('sast')}
                    >
                      📁 Local Source Code SAST
                    </button>
                    <button 
                      type="button"
                      style={{
                        flex: 1, padding: '8px 12px', borderRadius: '6px', border: 'none', cursor: 'pointer',
                        fontSize: '0.78rem', fontWeight: 600,
                        background: vulnType === 'url' ? 'var(--bg-card)' : 'transparent',
                        color: vulnType === 'url' ? 'var(--accent-cyan)' : 'var(--text-secondary)',
                        boxShadow: vulnType === 'url' ? '0 2px 8px rgba(0,0,0,0.3)' : 'none',
                        transition: 'all 0.2s'
                      }}
                      onClick={() => setVulnType('url')}
                    >
                      🌐 Remote URL Auditor
                    </button>
                  </div>
                  
                  {/* Scanner Form */}
                  <form onSubmit={runVulnerabilityScan}>
                    {vulnType === 'sast' ? (
                      <div>
                        <label style={{ fontSize: '0.7rem', fontWeight: 700, textTransform: 'uppercase', color: 'var(--text-muted)', display: 'block', marginBottom: '8px' }}>
                          Target Folder Directory (Absolute Path)
                        </label>
                        <input 
                          className="filter-input"
                          placeholder="e.g. C:\Users\Dell\Desktop\github-repo\project-dir"
                          value={vulnPathInput}
                          onChange={(e) => setVulnPathInput(e.target.value)}
                          style={{ margin: '0 0 1.5rem 0', width: '100%' }}
                        />
                      </div>
                    ) : (
                      <div>
                        <label style={{ fontSize: '0.7rem', fontWeight: 700, textTransform: 'uppercase', color: 'var(--text-muted)', display: 'block', marginBottom: '8px' }}>
                          Target Web Application URL
                        </label>
                        <input 
                          className="filter-input"
                          placeholder="e.g. https://example-vulnerable-site.com"
                          value={vulnUrlInput}
                          onChange={(e) => setVulnUrlInput(e.target.value)}
                          style={{ margin: '0 0 1.5rem 0', width: '100%' }}
                        />
                      </div>
                    )}
                    
                    <button 
                      type="submit" 
                      className={`btn btn-primary ${vulnLoading ? 'scanning' : ''}`}
                      style={{ width: '100%', justifyContent: 'center', padding: '12px' }}
                      disabled={vulnLoading}
                    >
                      {vulnLoading ? (
                        <span>🔍 Scanning Target Vectors...</span>
                      ) : (
                        <>
                          <span>🎯</span> <span>Begin Vulnerability Audit</span>
                        </>
                      )}
                    </button>
                  </form>
                  
                  {/* Dynamic Sonar Scanning Animation (Wow factor) */}
                  {vulnLoading && (
                    <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', marginTop: '2rem', padding: '1.5rem', background: 'rgba(0,0,0,0.2)', borderRadius: '12px', border: '1px solid var(--border)' }}>
                      <div className="sonar-ring-outer" style={{ position: 'relative', width: '80px', height: '80px', borderRadius: '50%', border: '2px solid rgba(6,182,212,0.4)', display: 'flex', alignItems: 'center', justify: 'center' }}>
                        <div className="sonar-ring-inner" style={{ width: '40px', height: '40px', borderRadius: '50%', border: '2px solid var(--accent-cyan)', animation: 'spin 1.5s linear infinite' }}></div>
                        <div style={{ position: 'absolute', color: 'var(--accent-cyan)', fontSize: '1.2rem', fontWeight: 700 }}>📡</div>
                      </div>
                      <div style={{ color: 'var(--accent-cyan)', fontSize: '0.8rem', fontWeight: 700, marginTop: '1rem', letterSpacing: '0.05em' }}>
                        PROBING HEURISTIC HEURISTICS...
                      </div>
                      <div style={{ color: 'var(--text-muted)', fontSize: '0.7rem', marginTop: '4px' }}>
                        Analyzing threat landscapes & cross-frame vectors
                      </div>
                    </div>
                  )}
                </div>
              </div>
              
              {/* Vulnerability Report Dashboard */}
              <div className="card">
                <div className="card-header">
                  <div className="card-title">📝 Security Audit Findings</div>
                  {vulnResults && (
                    <span className="risk-badge" style={{ background: vulnResults.summary.total > 0 ? 'rgba(239, 68, 68, 0.15)' : 'rgba(16, 185, 129, 0.15)', color: vulnResults.summary.total > 0 ? '#f87171' : '#34d399' }}>
                      {vulnResults.summary.total > 0 ? `⚠️ ${vulnResults.summary.total} Threats` : '🎉 100% SECURED'}
                    </span>
                  )}
                </div>
                <div className="card-body table-scroll" style={{ maxHeight: '420px', padding: '1rem' }}>
                  {!vulnResults ? (
                    <div className="empty-state" style={{ padding: '4rem 1rem' }}>
                      <div className="icon" style={{ fontSize: '2.5rem' }}>🎯</div>
                      <h3>No Scan Performed</h3>
                      <p>Enter a local path or external URL above and click analyze to check for bug bounties!</p>
                    </div>
                  ) : vulnResults.findings.length === 0 ? (
                    <div className="empty-state" style={{ padding: '4rem 1rem' }}>
                      <div className="icon" style={{ fontSize: '2.5rem', color: 'var(--accent-green)' }}>🏆</div>
                      <h3 style={{ color: 'var(--accent-green)' }}>No Exploitable Vulnerabilities Found</h3>
                      <p>Congratulations! This application target complies with leading standard secure coding patterns.</p>
                    </div>
                  ) : (
                    <div>
                      {/* Summary Badges */}
                      <div style={{ display: 'flex', gap: '8px', marginBottom: '1.5rem', flexWrap: 'wrap' }}>
                        <div style={{ flex: 1, minWidth: '90px', background: 'var(--bg-primary)', border: '1px solid var(--border)', borderRadius: '10px', padding: '10px', textAlign: 'center' }}>
                          <div style={{ fontSize: '0.65rem', fontWeight: 700, color: 'var(--text-muted)', textTransform: 'uppercase' }}>Critical</div>
                          <div style={{ fontSize: '1.2rem', fontWeight: 800, color: 'var(--accent-red)' }}>{vulnResults.summary.critical}</div>
                        </div>
                        <div style={{ flex: 1, minWidth: '90px', background: 'var(--bg-primary)', border: '1px solid var(--border)', borderRadius: '10px', padding: '10px', textAlign: 'center' }}>
                          <div style={{ fontSize: '0.65rem', fontWeight: 700, color: 'var(--text-muted)', textTransform: 'uppercase' }}>High</div>
                          <div style={{ fontSize: '1.2rem', fontWeight: 800, color: 'var(--accent-orange)' }}>{vulnResults.summary.high}</div>
                        </div>
                        <div style={{ flex: 1, minWidth: '90px', background: 'var(--bg-primary)', border: '1px solid var(--border)', borderRadius: '10px', padding: '10px', textAlign: 'center' }}>
                          <div style={{ fontSize: '0.65rem', fontWeight: 700, color: 'var(--text-muted)', textTransform: 'uppercase' }}>Medium</div>
                          <div style={{ fontSize: '1.2rem', fontWeight: 800, color: 'var(--accent-blue)' }}>{vulnResults.summary.medium}</div>
                        </div>
                        <div style={{ flex: 1, minWidth: '90px', background: 'var(--bg-primary)', border: '1px solid var(--border)', borderRadius: '10px', padding: '10px', textAlign: 'center' }}>
                          <div style={{ fontSize: '0.65rem', fontWeight: 700, color: 'var(--text-muted)', textTransform: 'uppercase' }}>Low</div>
                          <div style={{ fontSize: '1.2rem', fontWeight: 800, color: 'var(--text-secondary)' }}>{vulnResults.summary.low}</div>
                        </div>
                      </div>

                      {/* Timeline list of bugs */}
                      <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
                        {vulnResults.findings.map((f, i) => (
                          <div 
                            key={i} 
                            style={{
                              background: 'var(--bg-primary)',
                              border: '1px solid var(--border)',
                              borderLeft: `4px solid ${
                                f.severity === 'critical' ? 'var(--accent-red)' : f.severity === 'high' ? 'var(--accent-orange)' : f.severity === 'medium' ? 'var(--accent-blue)' : 'var(--text-muted)'
                              }`,
                              borderRadius: '8px',
                              padding: '12px 16px',
                              display: 'flex',
                              flexDirection: 'column',
                              gap: '6px'
                            }}
                          >
                            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                              <span style={{ fontSize: '0.85rem', fontWeight: 700, color: 'var(--text-primary)' }}>{f.name}</span>
                              <span className={`risk-badge ${f.severity}`} style={{ fontSize: '0.6rem', padding: '2px 8px' }}>{f.severity}</span>
                            </div>
                            
                            {f.type === 'sast' && (
                              <div style={{ fontSize: '0.72rem', color: 'var(--accent-cyan)', fontFamily: 'JetBrains Mono' }}>
                                File: {f.file} (Line {f.line})
                              </div>
                            )}
                            
                            <div style={{ fontSize: '0.78rem', color: 'var(--text-secondary)', lineHeight: '135%' }}>
                              {f.description}
                            </div>
                            
                            {f.content && (
                              <pre style={{ background: 'rgba(0,0,0,0.3)', padding: '6px 10px', borderRadius: '6px', fontSize: '0.72rem', fontFamily: 'JetBrains Mono', overflowX: 'auto', border: '1px dashed rgba(255,255,255,0.05)', color: '#fbbf24' }}>
                                <code>{f.content}</code>
                              </pre>
                            )}
                            
                            <div style={{ marginTop: '4px', borderTop: '1px solid rgba(255,255,255,0.05)', paddingTop: '6px', fontSize: '0.75rem', color: 'var(--accent-green)', lineHeight: '135%' }}>
                              <strong>Remediation:</strong> {f.remediation}
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              </div>

            </div>
          </div>
        )}

        {/* TAB PANEL: NETWORK */}
        {activeTab === 'network' && (
          <div className="tab-panel active">
            <div className="card">
              <div className="card-header">
                <div className="card-title">🌐 Active Outbound Connections & Open Ports</div>
              </div>
              <div className="filter-bar">
                <input 
                  className="filter-input" 
                  placeholder="Filter connections by process, remote IP or host..." 
                  value={netSearchQuery}
                  onChange={(e) => setNetSearchQuery(e.target.value)}
                />
                <button 
                  className={`filter-chip ${currentNetFilter === 'all' ? 'active' : ''}`} 
                  onClick={() => setCurrentNetFilter('all')}
                >
                  All
                </button>
                <button 
                  className={`filter-chip ${currentNetFilter === 'established' ? 'active' : ''}`} 
                  onClick={() => setCurrentNetFilter('established')}
                >
                  Established Conns
                </button>
                <button 
                  className={`filter-chip ${currentNetFilter === 'ai' ? 'active' : ''}`} 
                  onClick={() => setCurrentNetFilter('ai')}
                >
                  🤖 AI Endpoint Conns
                </button>
                <button 
                  className={`filter-chip ${currentNetFilter === 'suspicious' ? 'active' : ''}`} 
                  onClick={() => setCurrentNetFilter('suspicious')}
                >
                  ⚠️ Suspicious Ports
                </button>
              </div>
              <div className="card-body table-scroll">
                {filteredConnections.length === 0 ? (
                  <div className="empty-state">
                    <div className="icon">🌐</div>
                    <h3>No network connections match filters</h3>
                    <p>Verify network configurations and re-scan.</p>
                  </div>
                ) : (
                  <table className="process-table">
                    <thead>
                      <tr>
                        <th>Process & PID</th>
                        <th>Local Host Address</th>
                        <th>Remote IP Endpoint</th>
                        <th>Status</th>
                        <th>Risk Assessment</th>
                        <th>Connection Context</th>
                        <th>Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredConnections.map((c, idx) => (
                        <tr key={idx} className={`risk-${c.risk_level}`}>
                          <td>
                            <strong>{c.process_name}</strong> 
                            <span style={{ color: 'var(--text-muted)', fontFamily: 'JetBrains Mono', fontSize: '0.75rem' }}> ({c.pid})</span>
                          </td>
                          <td style={{ fontFamily: 'JetBrains Mono' }}>{c.local_addr}</td>
                          <td style={{ fontFamily: 'JetBrains Mono' }}>{c.remote_addr}</td>
                          <td>
                            <span 
                              className={`conn-status ${
                                c.status === 'ESTABLISHED' ? 'established' : c.status === 'LISTEN' ? 'listen' : 'other'
                              }`}
                            >
                              {c.status}
                            </span>
                          </td>
                          <td>
                            <span className={`risk-badge ${c.risk_level}`}>{c.risk_level}</span>
                          </td>
                          <td>
                            {c.is_ai_connection ? (
                              <span className="ai-badge">🤖 {c.ai_service}</span>
                            ) : c.hostname ? (
                              <span style={{ fontSize: '0.8rem' }}>{c.hostname}</span>
                            ) : c.risk_reasons.length > 0 ? (
                              c.risk_reasons[0]
                            ) : (
                              '—'
                            )}
                          </td>
                          <td>
                            {c.pid > 4 ? (
                              <button 
                                className="btn-kill"
                                onClick={() => handleTerminateProcess(c.pid, c.process_name)}
                              >
                                🎯 Kill
                              </button>
                            ) : '—'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            </div>
          </div>
        )}

        {/* TAB PANEL: SERVICES & AUTORUN */}
        {activeTab === 'services' && (
          <div className="tab-panel active">
            <div className="shield-grid">
              {/* Windows Background Services */}
              <div className="card">
                <div className="card-header">
                  <div className="card-title">⚙️ Active Background Services</div>
                </div>
                <div className="card-body table-scroll" style={{ maxHeight: '420px' }}>
                  {(!scanData.services?.services || scanData.services.services.length === 0) ? (
                    <div className="empty-state">
                      <div className="icon">⚙️</div>
                      <h3>No service data loaded</h3>
                      <p>Run a Deep Scan to analyze system services.</p>
                    </div>
                  ) : (
                    <table className="process-table">
                      <thead>
                        <tr>
                          <th>Service Display Name</th>
                          <th>Status</th>
                          <th>Start Mode</th>
                          <th>Risk</th>
                        </tr>
                      </thead>
                      <tbody>
                        {scanData.services.services.slice(0, 100).map(s => (
                          <tr key={s.name} className={`risk-${s.risk_level}`}>
                            <td title={s.description}>
                              <strong>{s.display_name}</strong>
                              <div style={{ fontSize: '0.75rem', color: 'var(--text-muted)' }}>{s.name}</div>
                            </td>
                            <td>
                              <span className={`conn-status ${s.state === 'Running' ? 'established' : 'other'}`}>
                                {s.state}
                              </span>
                            </td>
                            <td>{s.start_mode}</td>
                            <td>
                              <span className={`risk-badge ${s.risk_level}`}>{s.risk_level}</span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </div>
              </div>

              {/* Startup Programs */}
              <div className="card">
                <div className="card-header">
                  <div className="card-title">🚀 Startup Program Registry</div>
                </div>
                <div className="card-body table-scroll" style={{ maxHeight: '420px' }}>
                  {(!scanData.startup?.programs || scanData.startup.programs.length === 0) ? (
                    <div className="empty-state">
                      <div className="icon">🚀</div>
                      <h3>No startup keys detected</h3>
                      <p>Run a Deep Scan to identify background autostart registry hooks.</p>
                    </div>
                  ) : (
                    <table className="process-table">
                      <thead>
                        <tr>
                          <th>Registry Key Name</th>
                          <th>Trigger Command Path</th>
                          <th>Risk</th>
                        </tr>
                      </thead>
                      <tbody>
                        {scanData.startup.programs.map(p => (
                          <tr key={p.name} className={`risk-${p.risk_level}`}>
                            <td>
                              <strong>{p.name}</strong>
                              <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>{p.hive} runkeys</div>
                            </td>
                            <td title={p.command} style={{ fontSize: '0.75rem', fontFamily: 'JetBrains Mono' }}>
                              {p.command.length > 50 ? `...${p.command.slice(-50)}` : p.command}
                            </td>
                            <td>
                              <span className={`risk-badge ${p.risk_level}`}>{p.risk_level}</span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </div>
              </div>
            </div>
          </div>
        )}

        {/* TAB PANEL: SYSTEM HEALTH */}
        {activeTab === 'system' && (
          <div className="tab-panel active">
            <div className="card">
              <div className="card-header">
                <div className="card-title">💻 Physical Resources Monitor</div>
              </div>
              <div className="card-body">
                {!scanData.system ? (
                  <div className="empty-state">
                    <div className="icon">💻</div>
                    <h3>No telemetry metrics loaded</h3>
                    <p>Perform a Deep Scan to pull system health telemetry logs.</p>
                  </div>
                ) : (
                  <div className="sys-grid">
                    <div className="sys-item">
                      <div className="sys-item-label">Processor Thread Workload</div>
                      <div 
                        className="sys-value" 
                        style={{
                          color: scanData.system.cpu_percent > 80 ? 'var(--accent-red)' : scanData.system.cpu_percent > 50 ? 'var(--accent-orange)' : 'var(--accent-green)'
                        }}
                      >
                        {scanData.system.cpu_percent}%
                      </div>
                      <div className="progress-bar">
                        <div 
                          className={`progress-fill ${
                            scanData.system.cpu_percent > 80 ? 'red' : scanData.system.cpu_percent > 50 ? 'yellow' : 'green'
                          }`} 
                          style={{ width: `${scanData.system.cpu_percent}%` }}
                        ></div>
                      </div>
                      <div className="stat-sub">
                        {scanData.system.cpu_count} processor logical cores @ {scanData.system.cpu_freq} MHz
                      </div>
                    </div>

                    <div className="sys-item">
                      <div className="sys-item-label">RAM Volatile Memory Allocation</div>
                      <div 
                        className="sys-value" 
                        style={{
                          color: scanData.system.memory_percent > 80 ? 'var(--accent-red)' : scanData.system.memory_percent > 50 ? 'var(--accent-orange)' : 'var(--accent-green)'
                        }}
                      >
                        {scanData.system.memory_percent}%
                      </div>
                      <div className="progress-bar">
                        <div 
                          className={`progress-fill ${
                            scanData.system.memory_percent > 80 ? 'red' : scanData.system.memory_percent > 50 ? 'yellow' : 'green'
                          }`} 
                          style={{ width: `${scanData.system.memory_percent}%` }}
                        ></div>
                      </div>
                      <div className="stat-sub">
                        {scanData.system.memory_used_gb} / {scanData.system.memory_total_gb} GB physical memory allocated
                      </div>
                    </div>

                    <div className="sys-item">
                      <div className="sys-item-label">Storage Capacity Usage</div>
                      <div 
                        className="sys-value" 
                        style={{
                          color: scanData.system.disk_percent > 80 ? 'var(--accent-red)' : scanData.system.disk_percent > 50 ? 'var(--accent-orange)' : 'var(--accent-green)'
                        }}
                      >
                        {scanData.system.disk_percent}%
                      </div>
                      <div className="progress-bar">
                        <div 
                          className={`progress-fill ${
                            scanData.system.disk_percent > 80 ? 'red' : scanData.system.disk_percent > 50 ? 'yellow' : 'green'
                          }`} 
                          style={{ width: `${scanData.system.disk_percent}%` }}
                        ></div>
                      </div>
                      <div className="stat-sub">
                        {scanData.system.disk_used_gb} / {scanData.system.disk_total_gb} GB storage space filled
                      </div>
                    </div>

                    <div className="sys-item">
                      <div className="sys-item-label">Logged In User Sessions</div>
                      <div className="sys-value" style={{ color: 'var(--accent-cyan)' }}>
                        {scanData.system.users?.length || 0}
                      </div>
                      <div className="stat-sub" style={{ fontSize: '0.8rem', fontWeight: 600, marginTop: '8px' }}>
                        Active: {(scanData.system.users || []).join(', ') || 'None'}
                      </div>
                    </div>
                  </div>
                )}
              </div>
            </div>
          </div>
        )}

        {/* TAB PANEL: DEFENSE GUIDE */}
        {activeTab === 'defense-guide' && (
          <div className="tab-panel active">
            <div className="card">
              <div className="card-header">
                <div className="card-title">📚 AI & Website Security Training Guide</div>
              </div>
              <div className="card-body" style={{ padding: '1.5rem', lineHeight: '160%' }}>
                <h2 style={{ color: 'var(--accent-cyan)', fontSize: '1.3rem', borderBottom: '1px solid var(--border)', paddingBottom: '8px', marginBottom: '16px', display: 'flex', alignItems: 'center', gap: '8px' }}>
                  🛡️ How to Stop AI Agent Attacks & Background Viruses
                </h2>
                
                <p style={{ color: 'var(--text-secondary)', marginBottom: '1.5rem', fontSize: '0.88rem' }}>
                  When building websites or deploying AI assistants, malicious users can inject rogue system prompts or launch stealth background processes. Follow these critical security guidelines to harden your systems:
                </p>

                <div className="shield-grid" style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: '16px', marginBottom: '2rem' }}>
                  <div style={{ background: 'var(--bg-primary)', border: '1px solid var(--border)', borderRadius: '8px', padding: '16px' }}>
                    <h3 style={{ color: 'var(--accent-red)', fontSize: '0.95rem', marginBottom: '8px', display: 'flex', alignItems: 'center', gap: '6px' }}>🚫 1. Defend Against LLM Prompt Injection</h3>
                    <p style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
                      Never pass unsanitized user prompts directly into database query parameters or system command shells. Enforce strict parser filters and runtime sandboxes.
                    </p>
                  </div>
                  
                  <div style={{ background: 'var(--bg-primary)', border: '1px solid var(--border)', borderRadius: '8px', padding: '16px' }}>
                    <h3 style={{ color: 'var(--accent-orange)', fontSize: '0.95rem', marginBottom: '8px', display: 'flex', alignItems: 'center', gap: '6px' }}>🔒 2. Enforce Same-Origin CORS Policies</h3>
                    <p style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
                      Do NOT use wildcard CORS configurations (`Access-Control-Allow-Origin: *`) on your web apps. Broad CORS lets external rogue websites make cross-origin queries to hijack local memory ports.
                    </p>
                  </div>

                  <div style={{ background: 'var(--bg-primary)', border: '1px solid var(--border)', borderRadius: '8px', padding: '16px' }}>
                    <h3 style={{ color: 'var(--accent-green)', fontSize: '0.95rem', marginBottom: '8px', display: 'flex', alignItems: 'center', gap: '6px' }}>✨ 3. Safe Output Escape Bindings</h3>
                    <p style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
                      Escape HTML output characters before rendering them. Avoid utilizing raw JSX innerHTML bindings (`dangerouslySetInnerHTML`) which let hackers launch Cross-Site Scripting (XSS) cookies exploits.
                    </p>
                  </div>
                </div>

                <h2 style={{ color: 'var(--accent-cyan)', fontSize: '1.2rem', borderBottom: '1px solid var(--border)', paddingBottom: '8px', marginBottom: '12px' }}>
                  🎯 The Website Developer Security Rulebook
                </h2>
                
                <table className="process-table" style={{ marginBottom: '2rem', borderCollapse: 'collapse', width: '100%' }}>
                  <thead>
                    <tr>
                      <th style={{ width: '25%', padding: '10px', textAlign: 'left' }}>Attack Vector</th>
                      <th style={{ width: '45%', padding: '10px', textAlign: 'left' }}>Mechanism / Threat</th>
                      <th style={{ width: '30%', padding: '10px', textAlign: 'left' }}>Mitigation Protocol</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr>
                      <td style={{ color: 'var(--accent-red)', fontWeight: 'bold', padding: '12px 10px' }}>SQL Injection (SQLi)</td>
                      <td style={{ padding: '12px 10px' }}>Injecting malicious database quotes (e.g. `' OR '1'='1`) to trick logins or wipe storage partitions.</td>
                      <td style={{ padding: '12px 10px' }}><strong>Use Parameterized Queries</strong> / Prepared Statements at all times.</td>
                    </tr>
                    <tr>
                      <td style={{ color: 'var(--accent-orange)', fontWeight: 'bold', padding: '12px 10px' }}>Cross-Site Scripting (XSS)</td>
                      <td style={{ padding: '12px 10px' }}>Injecting persistent executable scripts into user feedback boards to read host cookies.</td>
                      <td style={{ padding: '12px 10px' }}><strong>Sanitize input buffers</strong> and escape characters on render.</td>
                    </tr>
                    <tr>
                      <td style={{ color: 'var(--accent-blue)', fontWeight: 'bold', padding: '12px 10px' }}>Clickjacking Exploits</td>
                      <td style={{ padding: '12px 10px' }}>Embedding target sites within highly transparent rogue iframes to capture random input clicks.</td>
                      <td style={{ padding: '12px 10px' }}>Add response header: <code style={{ color: 'var(--accent-cyan)' }}>X-Frame-Options: SAMEORIGIN</code>.</td>
                    </tr>
                  </tbody>
                </table>

                <h2 style={{ color: 'var(--accent-cyan)', fontSize: '1.2rem', borderBottom: '1px solid var(--border)', paddingBottom: '8px', marginBottom: '12px' }}>
                  ⚙️ Active Hardening Checklist
                </h2>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '10px', color: 'var(--text-secondary)', fontSize: '0.85rem', paddingLeft: '8px' }}>
                  <div style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
                    <span style={{ color: 'var(--accent-green)', fontWeight: 'bold', fontSize: '1.1rem' }}>✓</span> <span><strong>Content Security Policy (CSP):</strong> Configured strict source directories to restrict hostile Javascript executions.</span>
                  </div>
                  <div style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
                    <span style={{ color: 'var(--accent-green)', fontWeight: 'bold', fontSize: '1.1rem' }}>✓</span> <span><strong>Anti-Mime Sniffing:</strong> Injecting response headers `X-Content-Type-Options: nosniff`.</span>
                  </div>
                  <div style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
                    <span style={{ color: 'var(--accent-green)', fontWeight: 'bold', fontSize: '1.1rem' }}>✓</span> <span><strong>Isolated Host Bind:</strong> API listening strictly on local loopback `127.0.0.1` preventing route hijacking.</span>
                  </div>
                  <div style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
                    <span style={{ color: 'var(--accent-green)', fontWeight: 'bold', fontSize: '1.1rem' }}>✓</span> <span><strong>Proactive Guard Shield:</strong> Daemon watchdog monitors and locks out blacklisted files.</span>
                  </div>
                </div>

                <div style={{ background: 'rgba(6,182,212,0.05)', border: '1px solid rgba(6,182,212,0.15)', borderRadius: '10px', padding: '16px', marginTop: '2.5rem', textAlign: 'center' }}>
                  <span style={{ fontSize: '1.2rem' }}>🏆</span> <strong style={{ color: 'var(--accent-cyan)', marginLeft: '8px' }}>Security Status: Hardened & Compliant</strong>
                  <p style={{ fontSize: '0.78rem', color: 'var(--text-muted)', marginTop: '4px' }}>
                    This defense guide is fully active. Use it as a solid reference guide to secure websites and stop viruses!
                  </p>
                </div>

              </div>
            </div>
          </div>
        )}
      </main>
    </div>
  );
}
