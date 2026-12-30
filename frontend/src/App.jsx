import React, { useEffect, useState, useCallback } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  ClipboardList,
  Database,
  Flame,
  Lock,
  Play,
  RefreshCw,
  RotateCcw,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Terminal,
  UserX,
  X,
  Ban,
} from 'lucide-react';
import { api } from './api';

const NAV = [
  { id: 'overview', label: 'Overview', icon: Activity },
  { id: 'incidents', label: 'Incidents', icon: ShieldAlert },
  { id: 'approvals', label: 'Approvals', icon: ShieldCheck },
  { id: 'logs', label: 'Log Explorer', icon: Terminal },
  { id: 'rules', label: 'Rules & Playbooks', icon: Shield },
  { id: 'enforcement', label: 'Enforcement State', icon: Lock },
  { id: 'audit', label: 'Audit Trail', icon: ClipboardList },
  { id: 'simulator', label: 'Attack Simulator', icon: Flame },
];

const SCENARIOS = [
  {
    id: 'brute_force_geo',
    title: 'Brute Force + Unusual Login Location',
    severity: 'high',
    mitre: ['T1110.001', 'T1078', 'T1190'],
    description:
      'Injects 6 failed login attempts from a known Tor exit node followed by a successful login for alex.chen from Germany (baseline: US). Triggers correlation, AI explanation, and recommends temporary account suspension.',
  },
  {
    id: 'api_abuse',
    title: 'API Abuse & Credential Stuffing',
    severity: 'critical',
    mitre: ['T1046', 'T1190'],
    description:
      'Fires 10 high-velocity automated API requests from a flagged Dutch scanner IP targeting /admin, /auth/token, and /secrets/env.',
  },
  {
    id: 'priv_esc_probe',
    title: 'Privilege Escalation Probe',
    severity: 'high',
    mitre: ['T1548', 'T1190'],
    description:
      'Simulates repeated unauthorized POST attempts against /api/v1/iam/roles, /admin/users, and /secrets/rotate.',
  },
  {
    id: 'protected_target_test',
    title: 'Safety Guardrail Verification',
    severity: 'medium',
    mitre: ['T1078'],
    description:
      'Tests Sentinel’s deterministic policy engine by targeting the protected breakglass-admin account. The playbook action must be blocked automatically.',
  },
  {
    id: 'baseline_traffic',
    title: 'Benign Baseline Telemetry',
    severity: 'low',
    mitre: [],
    description:
      'Injects clean office logins, normal API report fetches, and Kubernetes health checks to calibrate statistical baselines.',
  },
];

function fmtTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

function fmtDateTime(iso) {
  if (!iso) return '—';
  return new Date(iso).toLocaleString([], {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

function riskColor(score) {
  if (score >= 85) return '#fb7185';
  if (score >= 65) return '#f97316';
  if (score >= 40) return '#facc15';
  return '#38bdf8';
}

export default function App() {
  const [view, setView] = useState('overview');
  const [health, setHealth] = useState(null);
  const [stats, setStats] = useState(null);
  const [incidents, setIncidents] = useState([]);
  const [actions, setActions] = useState([]);
  const [logs, setLogs] = useState([]);
  const [rules, setRules] = useState([]);
  const [playbooks, setPlaybooks] = useState([]);
  const [accounts, setAccounts] = useState([]);
  const [blockedIps, setBlockedIps] = useState([]);
  const [audit, setAudit] = useState([]);
  const [mitre, setMitre] = useState([]);

  const [selectedIncident, setSelectedIncident] = useState(null);
  const [incFilter, setIncFilter] = useState('');
  const [logQuery, setLogQuery] = useState('');
  const [logSource, setLogSource] = useState('');
  const [logSeverity, setLogSeverity] = useState('');
  const [busy, setBusy] = useState(false);
  const [toast, setToast] = useState(null);

  const showToast = (msg) => {
    setToast(msg);
    setTimeout(() => setToast(null), 3600);
  };

  const refreshAll = useCallback(async () => {
    try {
      const [h, st, inc, act, lg, rl, pb, acc, bip, aud, mt] = await Promise.all([
        api.health(),
        api.dashboardStats(),
        api.listIncidents(),
        api.listActions(),
        api.listLogs('?limit=150'),
        api.listRules(),
        api.listPlaybooks(),
        api.listAccounts(),
        api.listBlockedIps(),
        api.listAudit(),
        api.mitreMatrix(),
      ]);
      setHealth(h);
      setStats(st);
      setIncidents(inc.items);
      setActions(act.items);
      setLogs(lg.items);
      setRules(rl.items);
      setPlaybooks(pb.items);
      setAccounts(acc.items);
      setBlockedIps(bip.items);
      setAudit(aud.items);
      setMitre(mt.items);
    } catch (err) {
      console.error(err);
    }
  }, []);

  useEffect(() => {
    refreshAll();
    const timer = setInterval(refreshAll, 15000);
    return () => clearInterval(timer);
  }, [refreshAll]);

  const openIncident = async (id) => {
    try {
      const detail = await api.getIncident(id);
      setSelectedIncident(detail);
    } catch (err) {
      showToast(`Error: ${err.message}`);
    }
  };

  const handleSimulate = async (scenarioId) => {
    setBusy(true);
    try {
      const res = await api.simulate(scenarioId);
      await refreshAll();
      showToast(
        `Injected ${res.events_injected} events • ${res.incidents_triggered.length} incident(s) updated`,
      );
      if (res.incidents_triggered.length > 0 && view === 'overview') {
        openIncident(res.incidents_triggered[0]);
      }
    } catch (err) {
      showToast(`Simulation failed: ${err.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleApprove = async (actionId) => {
    setBusy(true);
    try {
      await api.approveAction(actionId, 'soc-admin');
      await refreshAll();
      if (selectedIncident) await openIncident(selectedIncident.id);
      showToast('Action approved, executed, and recorded in audit trail.');
    } catch (err) {
      showToast(`Error: ${err.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleReject = async (actionId) => {
    setBusy(true);
    try {
      await api.rejectAction(actionId, 'soc-admin', 'Rejected by analyst');
      await refreshAll();
      if (selectedIncident) await openIncident(selectedIncident.id);
      showToast('Action rejected and logged.');
    } catch (err) {
      showToast(`Error: ${err.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleRollback = async (actionId) => {
    setBusy(true);
    try {
      await api.rollbackAction(actionId, 'soc-admin', 'Reverted via SOC dashboard');
      await refreshAll();
      if (selectedIncident) await openIncident(selectedIncident.id);
      showToast('Action safely rolled back.');
    } catch (err) {
      showToast(`Error: ${err.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleReinvestigate = async (incidentId) => {
    setBusy(true);
    try {
      const updated = await api.reinvestigateIncident(incidentId);
      setSelectedIncident(updated);
      await refreshAll();
      showToast(`Investigation refreshed via ${updated.ai_provider}`);
    } catch (err) {
      showToast(`Error: ${err.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleRuleToggle = async (rule) => {
    try {
      await api.updateRule(rule.id, { enabled: !rule.enabled });
      await refreshAll();
      showToast(`${rule.name} ${!rule.enabled ? 'enabled' : 'disabled'}.`);
    } catch (err) {
      showToast(`Error: ${err.message}`);
    }
  };

  const handleSearchLogs = async () => {
    const params = new URLSearchParams();
    if (logQuery.trim()) params.set('q', logQuery.trim());
    if (logSource) params.set('source', logSource);
    if (logSeverity) params.set('severity', logSeverity);
    params.set('limit', '150');
    const data = await api.listLogs(`?${params.toString()}`);
    setLogs(data.items);
  };

  const pendingApprovalsCount = actions.filter((a) => a.status === 'pending_approval').length;
  const openIncidentsCount = incidents.filter((i) => i.status === 'open' || i.status === 'investigating').length;

  const filteredIncidents = incFilter
    ? incidents.filter((i) => i.severity === incFilter || i.status === incFilter)
    : incidents;

  const maxBar = Math.max(1, ...(stats?.timeline || []).map((t) => t.total));

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">
            <Shield size={18} />
          </div>
          <div>
            <div className="brand-name">SENTINEL</div>
            <div className="brand-sub">Autonomous SOC Agent</div>
          </div>
        </div>

        <div>
          <div className="nav-section-label">Operations</div>
          <nav className="nav-list">
            {NAV.map((item) => {
              const Icon = item.icon;
              const badge =
                item.id === 'approvals'
                  ? pendingApprovalsCount
                  : item.id === 'incidents'
                  ? openIncidentsCount
                  : 0;
              return (
                <button
                  key={item.id}
                  className={`nav-item ${view === item.id ? 'active' : ''}`}
                  onClick={() => setView(item.id)}
                >
                  <span className="nav-item-left">
                    <Icon size={16} />
                    {item.label}
                  </span>
                  {badge > 0 && (
                    <span className={`nav-badge ${item.id === 'approvals' ? 'alert' : ''}`}>
                      {badge}
                    </span>
                  )}
                </button>
              );
            })}
          </nav>
        </div>

        <div className="sidebar-footer">
          <strong>
            <Lock size={13} /> Human-in-the-Loop Active
          </strong>
          LLM cannot independently execute destructive actions. Every response passes deterministic
          policy checks and requires admin approval.
        </div>
      </aside>

      <main className="main">
        <header className="topbar">
          <div>
            <h1 className="page-title">
              {NAV.find((n) => n.id === view)?.label || 'Overview'}
            </h1>
            <p className="page-sub">
              Real-time infrastructure monitoring, correlation, threat intelligence & governed
              response.
            </p>
          </div>
          <div className="topbar-actions">
            <span className="status-pill">
              <span className="status-dot" />
              {health ? `${health.database} · ${health.llm_provider}` : 'Connecting...'}
            </span>
            <button
              className="btn btn-primary"
              disabled={busy}
              onClick={() => handleSimulate('brute_force_geo')}
            >
              <Flame size={14} /> Simulate Attack
            </button>
            <button className="btn" onClick={refreshAll}>
              <RefreshCw size={14} /> Refresh
            </button>
          </div>
        </header>

        {view === 'overview' && stats && (
          <>
            <section className="grid-kpi">
              <div className="card">
                <div className="kpi-label">
                  <span>Active Incidents</span>
                  <ShieldAlert size={15} color="#fb7185" />
                </div>
                <div className="kpi-value">{stats.kpis.active_incidents}</div>
                <div className="kpi-meta">
                  {stats.kpis.total_incidents} total correlated · avg risk {stats.kpis.avg_risk_score}
                </div>
              </div>
              <div className="card">
                <div className="kpi-label">
                  <span>Pending Approvals</span>
                  <ShieldCheck size={15} color="#facc15" />
                </div>
                <div className="kpi-value">{stats.kpis.pending_approvals}</div>
                <div className="kpi-meta">
                  {stats.kpis.executed_actions} executed under admin governance
                </div>
              </div>
              <div className="card">
                <div className="kpi-label">
                  <span>Logs Ingested</span>
                  <Database size={15} color="#38bdf8" />
                </div>
                <div className="kpi-value">{stats.kpis.total_logs}</div>
                <div className="kpi-meta">Auth, API, server & firewall telemetry</div>
              </div>
              <div className="card">
                <div className="kpi-label">
                  <span>Active Containments</span>
                  <Lock size={15} color="#34d399" />
                </div>
                <div className="kpi-value">
                  {stats.kpis.suspended_accounts + stats.kpis.blocked_ips}
                </div>
                <div className="kpi-meta">
                  {stats.kpis.suspended_accounts} accounts · {stats.kpis.blocked_ips} blocked IPs
                </div>
              </div>
            </section>

            <section className="grid-2">
              <div className="card">
                <div className="card-header">
                  <h2 className="card-title">
                    <Activity size={15} color="#38bdf8" /> Telemetry & Suspicious Event Velocity
                  </h2>
                  <span className="badge badge-neutral">Live 2m buckets</span>
                </div>
                <div className="chart-bars">
                  {stats.timeline.map((b, idx) => {
                    const benign = Math.max(0, b.total - b.suspicious);
                    const benignH = Math.round((benign / maxBar) * 105);
                    const suspH = Math.round((b.suspicious / maxBar) * 105);
                    return (
                      <div className="chart-col" key={idx} title={`${b.label}: ${b.total} total (${b.suspicious} suspicious)`}>
                        <div className="bar-stack">
                          {suspH > 0 && <div className="bar-suspicious" style={{ height: `${suspH}px` }} />}
                          {benignH > 0 && <div className="bar-benign" style={{ height: `${benignH}px` }} />}
                          {b.total === 0 && <div style={{ height: '3px', background: '#1e293b', borderRadius: 2 }} />}
                        </div>
                        <span className="chart-label">{b.label}</span>
                      </div>
                    );
                  })}
                </div>
              </div>

              <div className="card">
                <div className="card-header">
                  <h2 className="card-title">
                    <Shield size={15} color="#a5b4fc" /> MITRE ATT&CK Coverage
                  </h2>
                </div>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 9 }}>
                  {mitre.map((m) => (
                    <div
                      key={m.technique}
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        justifyContent: 'space-between',
                        gap: 8,
                        padding: '8px 10px',
                        borderRadius: 8,
                        background: 'var(--bg-elevated)',
                        border: '1px solid var(--border-subtle)',
                      }}
                    >
                      <div>
                        <div style={{ fontSize: 12.5, fontWeight: 600 }}>{m.tactic}</div>
                        <div style={{ fontSize: 11.5, color: 'var(--text-dim)' }}>{m.technique_name}</div>
                      </div>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                        <span className="badge badge-mitre">{m.technique}</span>
                        <span
                          className={`badge ${m.detections > 0 ? 'badge-high' : 'badge-neutral'}`}
                        >
                          {m.detections}
                        </span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </section>

            <section className="card">
              <div className="card-header">
                <h2 className="card-title">
                  <AlertTriangle size={15} color="#f97316" /> Top Prioritized Incidents
                </h2>
                <button className="btn btn-sm" onClick={() => setView('incidents')}>
                  View All
                </button>
              </div>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Incident</th>
                      <th>Severity</th>
                      <th>Risk Score</th>
                      <th>Affected Entity</th>
                      <th>MITRE</th>
                      <th>Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {stats.top_incidents.length === 0 ? (
                      <tr>
                        <td colSpan={6} className="empty-state">
                          No incidents yet. Trigger a scenario from the Attack Simulator.
                        </td>
                      </tr>
                    ) : (
                      stats.top_incidents.map((inc) => (
                        <tr key={inc.id} className="clickable" onClick={() => openIncident(inc.id)}>
                          <td>
                            <div className="mono" style={{ fontSize: 11.5, color: 'var(--accent)' }}>
                              {inc.id}
                            </div>
                            <div style={{ fontWeight: 500 }}>{inc.title}</div>
                          </td>
                          <td>
                            <span className={`badge badge-${inc.severity}`}>{inc.severity}</span>
                          </td>
                          <td>
                            <div className="risk-meter">
                              <div className="risk-track">
                                <div
                                  className="risk-fill"
                                  style={{ width: `${inc.risk_score}%`, background: riskColor(inc.risk_score) }}
                                />
                              </div>
                              <span className="mono" style={{ fontSize: 12 }}>{inc.risk_score}</span>
                            </div>
                          </td>
                          <td className="mono" style={{ fontSize: 12 }}>
                            {inc.affected_user || inc.affected_ips?.[0] || '—'}
                          </td>
                          <td>
                            <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>
                              {(inc.mitre_techniques || []).slice(0, 3).map((t) => (
                                <span key={t} className="badge badge-mitre">{t}</span>
                              ))}
                            </div>
                          </td>
                          <td>
                            <span className={`badge badge-${inc.status === 'open' ? 'medium' : 'success'}`}>
                              {inc.status}
                            </span>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </section>
          </>
        )}

        {view === 'incidents' && (
          <section className="card">
            <div className="card-header">
              <h2 className="card-title">Correlated Security Incidents</h2>
              <div style={{ display: 'flex', gap: 8 }}>
                {['', 'critical', 'high', 'medium', 'contained'].map((f) => (
                  <button
                    key={f || 'all'}
                    className={`btn btn-sm ${incFilter === f ? 'btn-primary' : ''}`}
                    onClick={() => setIncFilter(f)}
                  >
                    {f || 'All'}
                  </button>
                ))}
              </div>
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>ID / Title</th>
                    <th>Severity</th>
                    <th>Risk</th>
                    <th>Events</th>
                    <th>Target</th>
                    <th>Actions</th>
                    <th>Status</th>
                    <th>Last Seen</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredIncidents.map((inc) => {
                    const pending = (inc.action_requests || []).filter(
                      (a) => a.status === 'pending_approval',
                    ).length;
                    return (
                      <tr key={inc.id} className="clickable" onClick={() => openIncident(inc.id)}>
                        <td>
                          <div className="mono" style={{ fontSize: 11.5, color: 'var(--accent)' }}>
                            {inc.id}
                          </div>
                          <div style={{ fontWeight: 600 }}>{inc.title}</div>
                        </td>
                        <td>
                          <span className={`badge badge-${inc.severity}`}>{inc.severity}</span>
                        </td>
                        <td className="mono">{inc.risk_score}/100</td>
                        <td className="mono">{inc.event_count}</td>
                        <td className="mono" style={{ fontSize: 12 }}>
                          {inc.affected_user || '—'}
                          <div style={{ color: 'var(--text-dim)', fontSize: 11 }}>
                            {inc.affected_ips?.join(', ')}
                          </div>
                        </td>
                        <td>
                          {pending > 0 ? (
                            <span className="badge badge-critical">{pending} pending</span>
                          ) : (
                            <span className="badge badge-neutral">
                              {(inc.action_requests || []).length} total
                            </span>
                          )}
                        </td>
                        <td>
                          <span className={`badge badge-${inc.status === 'contained' || inc.status === 'resolved' ? 'success' : 'medium'}`}>
                            {inc.status}
                          </span>
                        </td>
                        <td className="mono" style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                          {fmtTime(inc.last_seen)}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {view === 'approvals' && (
          <section className="card">
            <div className="card-header">
              <h2 className="card-title">
                <ShieldCheck size={16} color="#34d399" /> Human-in-the-Loop Playbook Governance
              </h2>
              <span className="badge badge-success">Deterministic Policy Gate</span>
            </div>
            {actions.length === 0 ? (
              <div className="empty-state">No response actions queued yet.</div>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                {actions.map((a) => (
                  <div
                    key={a.id}
                    style={{
                      background: 'var(--bg-elevated)',
                      border: '1px solid var(--border)',
                      borderRadius: 10,
                      padding: 16,
                    }}
                  >
                    <div
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        gap: 12,
                        alignItems: 'flex-start',
                        flexWrap: 'wrap',
                      }}
                    >
                      <div>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                          <span className="mono" style={{ fontWeight: 600, color: '#f8fafc' }}>
                            {a.action_type}
                          </span>
                          <span className="badge badge-mitre">target: {a.target}</span>
                          <span className={`badge badge-${a.risk_level}`}>{a.risk_level} risk</span>
                          <span className={`badge ${a.reversible ? 'badge-low' : 'badge-neutral'}`}>
                            {a.reversible ? 'Reversible' : 'Irreversible'}
                          </span>
                          <span
                            className={`badge ${
                              a.status === 'executed'
                                ? 'badge-success'
                                : a.status === 'pending_approval'
                                ? 'badge-medium'
                                : a.status === 'blocked_by_policy' || a.status === 'rejected'
                                ? 'badge-critical'
                                : 'badge-neutral'
                            }`}
                          >
                            {a.status.replace(/_/g, ' ')}
                          </span>
                        </div>
                        <p style={{ margin: '8px 0 0', fontSize: 13, color: 'var(--text-muted)' }}>
                          {a.reason}
                        </p>
                      </div>
                      <div style={{ display: 'flex', gap: 8 }}>
                        <button
                          className="btn btn-sm"
                          onClick={() => openIncident(a.incident_id)}
                        >
                          {a.incident_id}
                        </button>
                        {a.status === 'pending_approval' && a.policy_check_passed && (
                          <>
                            <button
                              className="btn btn-success btn-sm"
                              disabled={busy}
                              onClick={() => handleApprove(a.id)}
                            >
                              <CheckCircle2 size={13} /> Approve & Execute
                            </button>
                            <button
                              className="btn btn-danger btn-sm"
                              disabled={busy}
                              onClick={() => handleReject(a.id)}
                            >
                              Reject
                            </button>
                          </>
                        )}
                        {a.status === 'executed' && a.reversible && (
                          <button
                            className="btn btn-sm"
                            disabled={busy}
                            onClick={() => handleRollback(a.id)}
                          >
                            <RotateCcw size={13} /> Rollback
                          </button>
                        )}
                      </div>
                    </div>
                    <div className="policy-note">
                      <strong>Policy Check ({a.policy_check_passed ? 'PASS' : 'BLOCKED'}):</strong>{' '}
                      {a.policy_notes}
                      {a.approved_by && ` · Approved by ${a.approved_by}`}
                      {a.rolled_back_at && ` · Rolled back at ${fmtDateTime(a.rolled_back_at)}`}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </section>
        )}

        {view === 'logs' && (
          <section className="card">
            <div className="card-header" style={{ flexWrap: 'wrap' }}>
              <h2 className="card-title">Log Explorer</h2>
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                <input
                  className="input"
                  placeholder="Search user, IP, endpoint, message..."
                  value={logQuery}
                  onChange={(e) => setLogQuery(e.target.value)}
                  onKeyDown={(e) => e.key === 'Enter' && handleSearchLogs()}
                  style={{ width: 250 }}
                />
                <select
                  className="select"
                  value={logSource}
                  onChange={(e) => setLogSource(e.target.value)}
                >
                  <option value="">All sources</option>
                  <option value="auth">auth</option>
                  <option value="api">api</option>
                  <option value="server">server</option>
                  <option value="firewall">firewall</option>
                </select>
                <select
                  className="select"
                  value={logSeverity}
                  onChange={(e) => setLogSeverity(e.target.value)}
                >
                  <option value="">All severities</option>
                  <option value="critical">critical</option>
                  <option value="high">high</option>
                  <option value="medium">medium</option>
                  <option value="low">low</option>
                  <option value="info">info</option>
                </select>
                <button className="btn btn-primary btn-sm" onClick={handleSearchLogs}>
                  <Search size={13} /> Search
                </button>
              </div>
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Source</th>
                    <th>Event Type</th>
                    <th>Severity</th>
                    <th>Source IP / Geo</th>
                    <th>User</th>
                    <th>Message</th>
                  </tr>
                </thead>
                <tbody>
                  {logs.map((l) => (
                    <tr key={l.id}>
                      <td className="mono" style={{ fontSize: 11.5, whiteSpace: 'nowrap' }}>
                        {fmtTime(l.timestamp)}
                      </td>
                      <td>
                        <span className="badge badge-neutral">{l.source}</span>
                      </td>
                      <td className="mono" style={{ fontSize: 12 }}>
                        {l.event_type}
                      </td>
                      <td>
                        <span className={`badge badge-${l.severity}`}>{l.severity}</span>
                      </td>
                      <td className="mono" style={{ fontSize: 11.5 }}>
                        {l.source_ip || '—'}
                        {l.geo_country && (
                          <span style={{ color: 'var(--text-dim)' }}> ({l.geo_country})</span>
                        )}
                      </td>
                      <td className="mono" style={{ fontSize: 12 }}>
                        {l.username || '—'}
                      </td>
                      <td style={{ fontSize: 12.5, color: 'var(--text-muted)' }}>{l.message}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {view === 'rules' && (
          <div className="grid-equal">
            <section className="card">
              <div className="card-header">
                <h2 className="card-title">Detection Rules (MITRE Mapped)</h2>
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 11 }}>
                {rules.map((r) => (
                  <div
                    key={r.id}
                    style={{
                      padding: 14,
                      borderRadius: 10,
                      background: 'var(--bg-elevated)',
                      border: '1px solid var(--border)',
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', gap: 10 }}>
                      <div>
                        <div style={{ fontWeight: 600, fontSize: 13.5 }}>{r.name}</div>
                        <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 3 }}>
                          {r.description}
                        </div>
                      </div>
                      <button
                        className={`toggle ${r.enabled ? 'on' : ''}`}
                        onClick={() => handleRuleToggle(r)}
                        aria-label={`Toggle ${r.name}`}
                      />
                    </div>
                    <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 10 }}>
                      <span className="badge badge-mitre">{r.mitre_technique}</span>
                      <span className={`badge badge-${r.severity}`}>{r.severity}</span>
                      <span className="badge badge-neutral">
                        threshold: {r.threshold} / {r.window_minutes}m
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            </section>

            <section className="card">
              <div className="card-header">
                <h2 className="card-title">Response Playbooks & Policies</h2>
              </div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 11 }}>
                {playbooks.map((p) => (
                  <div
                    key={p.id}
                    style={{
                      padding: 14,
                      borderRadius: 10,
                      background: 'var(--bg-elevated)',
                      border: '1px solid var(--border)',
                    }}
                  >
                    <div style={{ fontWeight: 600, fontSize: 13.5 }}>{p.name}</div>
                    <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 3 }}>
                      {p.description}
                    </div>
                    <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 10 }}>
                      <span className="badge badge-mitre">{p.action_type}</span>
                      <span className={`badge badge-${p.risk_level}`}>{p.risk_level} risk</span>
                      <span className={`badge ${p.requires_approval ? 'badge-medium' : 'badge-success'}`}>
                        {p.requires_approval ? 'Approval Required' : 'Auto Allowed'}
                      </span>
                      <span className="badge badge-neutral">
                        {p.reversible ? 'Reversible' : 'Non-reversible'}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            </section>
          </div>
        )}

        {view === 'enforcement' && (
          <div className="grid-equal">
            <section className="card">
              <div className="card-header">
                <h2 className="card-title">
                  <UserX size={15} color="#f97316" /> Managed Accounts
                </h2>
              </div>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Account</th>
                      <th>Home Geo</th>
                      <th>Status</th>
                      <th>Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {accounts.map((a) => (
                      <tr key={a.username}>
                        <td>
                          <div className="mono" style={{ fontWeight: 600 }}>
                            {a.username}
                          </div>
                          <div style={{ fontSize: 11, color: 'var(--text-dim)' }}>
                            {a.role}
                            {a.is_protected && ' · PROTECTED'}
                          </div>
                        </td>
                        <td className="mono" style={{ fontSize: 12 }}>
                          {a.home_city}, {a.home_country}
                        </td>
                        <td>
                          <span
                            className={`badge ${
                              a.status === 'suspended'
                                ? 'badge-critical'
                                : a.status === 'password_reset_required'
                                ? 'badge-medium'
                                : 'badge-success'
                            }`}
                          >
                            {a.status.replace(/_/g, ' ')}
                          </span>
                        </td>
                        <td>
                          {a.status !== 'active' && (
                            <button
                              className="btn btn-sm btn-success"
                              onClick={async () => {
                                await api.restoreAccount(a.username);
                                await refreshAll();
                                showToast(`Account ${a.username} restored.`);
                              }}
                            >
                              Restore
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>

            <section className="card">
              <div className="card-header">
                <h2 className="card-title">
                  <Ban size={15} color="#fb7185" /> Blocked IPs (Edge Firewall)
                </h2>
              </div>
              {blockedIps.length === 0 ? (
                <div className="empty-state">No IPs currently blocked.</div>
              ) : (
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>IP Address</th>
                        <th>Status</th>
                        <th>Blocked By</th>
                        <th>Action</th>
                      </tr>
                    </thead>
                    <tbody>
                      {blockedIps.map((b) => (
                        <tr key={b.ip}>
                          <td className="mono">{b.ip}</td>
                          <td>
                            <span className={`badge ${b.active ? 'badge-critical' : 'badge-neutral'}`}>
                              {b.active ? 'blocked' : 'unblocked'}
                            </span>
                          </td>
                          <td className="mono" style={{ fontSize: 12 }}>
                            {b.blocked_by}
                          </td>
                          <td>
                            {b.active && (
                              <button
                                className="btn btn-sm"
                                onClick={async () => {
                                  await api.unblockIp(b.ip);
                                  await refreshAll();
                                  showToast(`IP ${b.ip} unblocked.`);
                                }}
                              >
                                Unblock
                              </button>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          </div>
        )}

        {view === 'audit' && (
          <section className="card">
            <div className="card-header">
              <h2 className="card-title">Immutable Audit Trail</h2>
              <span className="badge badge-neutral">{audit.length} events</span>
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Timestamp</th>
                    <th>Actor</th>
                    <th>Action</th>
                    <th>Target</th>
                    <th>Outcome</th>
                    <th>Incident</th>
                  </tr>
                </thead>
                <tbody>
                  {audit.map((a) => (
                    <tr key={a.id}>
                      <td className="mono" style={{ fontSize: 11.5, whiteSpace: 'nowrap' }}>
                        {fmtDateTime(a.timestamp)}
                      </td>
                      <td>
                        <div className="mono" style={{ fontSize: 12 }}>{a.actor}</div>
                        <div style={{ fontSize: 10.5, color: 'var(--text-dim)' }}>{a.actor_type}</div>
                      </td>
                      <td className="mono" style={{ fontSize: 12 }}>{a.action}</td>
                      <td className="mono" style={{ fontSize: 12 }}>{a.target || '—'}</td>
                      <td>
                        <span
                          className={`badge ${
                            a.outcome === 'success'
                              ? 'badge-success'
                              : a.outcome === 'denied'
                              ? 'badge-critical'
                              : 'badge-medium'
                          }`}
                        >
                          {a.outcome}
                        </span>
                      </td>
                      <td>
                        {a.incident_id ? (
                          <button className="btn btn-sm" onClick={() => openIncident(a.incident_id)}>
                            {a.incident_id}
                          </button>
                        ) : (
                          '—'
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {view === 'simulator' && (
          <section>
            <div className="card" style={{ marginBottom: 16 }}>
              <h2 className="card-title" style={{ marginBottom: 6 }}>
                <Flame size={16} color="#f97316" /> Simulated Attack Environment
              </h2>
              <p style={{ margin: 0, fontSize: 13, color: 'var(--text-muted)' }}>
                Launch realistic multi-stage security scenarios against Sentinel’s live ingestion,
                threat intelligence, correlation, AI investigation, and policy enforcement pipeline.
              </p>
            </div>
            <div className="sim-grid">
              {SCENARIOS.map((sc) => (
                <div className="sim-card" key={sc.id}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span className={`badge badge-${sc.severity}`}>{sc.severity}</span>
                    <div style={{ display: 'flex', gap: 4 }}>
                      {sc.mitre.map((t) => (
                        <span key={t} className="badge badge-mitre">{t}</span>
                      ))}
                    </div>
                  </div>
                  <div style={{ fontWeight: 600, fontSize: 15, color: '#f8fafc' }}>{sc.title}</div>
                  <p style={{ margin: 0, fontSize: 12.5, color: 'var(--text-muted)', lineHeight: 1.5 }}>
                    {sc.description}
                  </p>
                  <div style={{ marginTop: 'auto', paddingTop: 6 }}>
                    <button
                      className="btn btn-primary"
                      disabled={busy}
                      onClick={() => handleSimulate(sc.id)}
                    >
                      <Play size={13} /> Run Scenario
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </section>
        )}
      </main>

      {/* Incident Detail Drawer */}
      {selectedIncident && (
        <div className="drawer-backdrop" onClick={() => setSelectedIncident(null)}>
          <div className="drawer" onClick={(e) => e.stopPropagation()}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 12 }}>
              <div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 6 }}>
                  <span className="mono" style={{ color: 'var(--accent)', fontWeight: 600 }}>
                    {selectedIncident.id}
                  </span>
                  <span className={`badge badge-${selectedIncident.severity}`}>
                    {selectedIncident.severity}
                  </span>
                  <span className="badge badge-neutral">
                    risk {selectedIncident.risk_score}/100
                  </span>
                </div>
                <h2 style={{ margin: 0, fontSize: 19, color: '#f8fafc' }}>
                  {selectedIncident.title}
                </h2>
              </div>
              <button className="btn btn-sm" onClick={() => setSelectedIncident(null)}>
                <X size={15} />
              </button>
            </div>

            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
              {(selectedIncident.mitre_tactics || []).map((t) => (
                <span key={t} className="badge badge-neutral">{t}</span>
              ))}
              {(selectedIncident.mitre_techniques || []).map((t) => (
                <span key={t} className="badge badge-mitre">{t}</span>
              ))}
            </div>

            {/* AI Investigation Panel */}
            <div className="ai-panel">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 7, fontWeight: 600, color: '#e0f2fe' }}>
                  <Sparkles size={15} color="#38bdf8" /> AI Incident Investigation
                </div>
                <button
                  className="btn btn-sm"
                  disabled={busy}
                  onClick={() => handleReinvestigate(selectedIncident.id)}
                >
                  <RefreshCw size={12} /> Re-analyze
                </button>
              </div>
              <p style={{ margin: '0 0 10px', fontSize: 13, lineHeight: 1.55, color: '#e2e8f0' }}>
                {selectedIncident.ai_explanation}
              </p>
              <div style={{ fontSize: 11.5, fontWeight: 600, color: 'var(--text-muted)', marginBottom: 5 }}>
                RECOMMENDED REMEDIATION (REQUIRES APPROVAL)
              </div>
              <ul style={{ margin: 0, paddingLeft: 18, fontSize: 12.5, color: '#cbd5e1', lineHeight: 1.6 }}>
                {(selectedIncident.ai_remediation || []).map((step, i) => (
                  <li key={i}>{step}</li>
                ))}
              </ul>
              <div style={{ marginTop: 10, fontSize: 11, color: 'var(--text-dim)' }} className="mono">
                provider: {selectedIncident.ai_provider} · confidence: {selectedIncident.ai_confidence}
              </div>
            </div>

            {/* Threat Intel */}
            {selectedIncident.threat_intel && selectedIncident.threat_intel.length > 0 && (
              <div>
                <h3 className="card-title" style={{ marginBottom: 8 }}>Threat Intelligence</h3>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                  {selectedIncident.threat_intel.map((ti) => (
                    <div
                      key={ti.ip}
                      style={{
                        padding: 12,
                        borderRadius: 9,
                        background: 'var(--bg-card)',
                        border: '1px solid var(--border)',
                        fontSize: 12.5,
                      }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                        <span className="mono" style={{ fontWeight: 600 }}>{ti.ip}</span>
                        <span className={`badge ${ti.reputation_score >= 70 ? 'badge-critical' : 'badge-success'}`}>
                          score {ti.reputation_score}/100
                        </span>
                      </div>
                      <div style={{ color: 'var(--text-muted)', marginTop: 4 }}>
                        {ti.category} · {ti.city}, {ti.country} · {ti.isp}
                        {ti.is_tor && ' · TOR EXIT NODE'}
                        {ti.is_vpn && ' · VPN'}
                      </div>
                      <div style={{ color: 'var(--text-dim)', marginTop: 3, fontSize: 12 }}>{ti.notes}</div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Recommended Playbook Actions */}
            <div>
              <h3 className="card-title" style={{ marginBottom: 8 }}>Playbook Actions</h3>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 9 }}>
                {(selectedIncident.action_requests || []).map((a) => (
                  <div
                    key={a.id}
                    style={{
                      padding: 12,
                      borderRadius: 9,
                      background: 'var(--bg-card)',
                      border: '1px solid var(--border)',
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 7, flexWrap: 'wrap' }}>
                        <span className="mono" style={{ fontWeight: 600 }}>{a.action_type}</span>
                        <span className="badge badge-mitre">{a.target}</span>
                        <span className="badge badge-neutral">{a.status.replace(/_/g, ' ')}</span>
                      </div>
                      <div style={{ display: 'flex', gap: 6 }}>
                        {a.status === 'pending_approval' && a.policy_check_passed && (
                          <>
                            <button className="btn btn-success btn-sm" disabled={busy} onClick={() => handleApprove(a.id)}>
                              Approve
                            </button>
                            <button className="btn btn-danger btn-sm" disabled={busy} onClick={() => handleReject(a.id)}>
                              Reject
                            </button>
                          </>
                        )}
                        {a.status === 'executed' && a.reversible && (
                          <button className="btn btn-sm" disabled={busy} onClick={() => handleRollback(a.id)}>
                            <RotateCcw size={12} /> Rollback
                          </button>
                        )}
                      </div>
                    </div>
                    <div className="policy-note">{a.policy_notes}</div>
                  </div>
                ))}
              </div>
            </div>

            {/* Correlated Event Timeline */}
            <div>
              <h3 className="card-title" style={{ marginBottom: 8 }}>
                Correlated Events ({(selectedIncident.events || []).length})
              </h3>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 7 }}>
                {(selectedIncident.events || []).map((ev) => (
                  <div
                    key={ev.id}
                    style={{
                      padding: '9px 11px',
                      borderRadius: 8,
                      background: 'var(--bg-card)',
                      border: '1px solid var(--border-subtle)',
                      fontSize: 12,
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8 }}>
                      <span className="mono" style={{ color: 'var(--accent)' }}>
                        {ev.source}:{ev.event_type}
                      </span>
                      <span className="mono" style={{ color: 'var(--text-dim)' }}>
                        {fmtTime(ev.timestamp)}
                      </span>
                    </div>
                    <div style={{ color: 'var(--text-muted)', marginTop: 3 }}>{ev.message}</div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {toast && (
        <div className="toast">
          <CheckCircle2 size={15} color="#34d399" />
          {toast}
        </div>
      )}
    </div>
  );
}
