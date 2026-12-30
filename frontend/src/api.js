const API_BASE = import.meta.env.VITE_API_URL || '';

async function request(path, options = {}) {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
    ...options,
  });
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.detail || `Request failed (${res.status})`);
  }
  return res.json();
}

export const api = {
  health: () => request('/api/health'),
  dashboardStats: () => request('/api/dashboard/stats'),
  listIncidents: (params = '') => request(`/api/incidents${params}`),
  getIncident: (id) => request(`/api/incidents/${id}`),
  updateIncidentStatus: (id, status) =>
    request(`/api/incidents/${id}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ status }),
    }),
  reinvestigateIncident: (id) =>
    request(`/api/incidents/${id}/investigate`, { method: 'POST' }),
  listActions: (params = '') => request(`/api/actions${params}`),
  approveAction: (id, adminName = 'soc-admin') =>
    request(`/api/actions/${id}/approve`, {
      method: 'POST',
      body: JSON.stringify({ admin_name: adminName }),
    }),
  rejectAction: (id, adminName = 'soc-admin', note = '') =>
    request(`/api/actions/${id}/reject`, {
      method: 'POST',
      body: JSON.stringify({ admin_name: adminName, note }),
    }),
  rollbackAction: (id, adminName = 'soc-admin', note = '') =>
    request(`/api/actions/${id}/rollback`, {
      method: 'POST',
      body: JSON.stringify({ admin_name: adminName, note }),
    }),
  listLogs: (query = '') => request(`/api/logs${query}`),
  ingestLog: (payload) =>
    request('/api/logs/ingest', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  listRules: () => request('/api/rules'),
  updateRule: (id, payload) =>
    request(`/api/rules/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),
  listPlaybooks: () => request('/api/playbooks'),
  listAccounts: () => request('/api/accounts'),
  restoreAccount: (username) =>
    request(`/api/accounts/${encodeURIComponent(username)}/restore`, { method: 'POST' }),
  listBlockedIps: () => request('/api/blocked-ips'),
  unblockIp: (ip) =>
    request(`/api/blocked-ips/${encodeURIComponent(ip)}/unblock`, { method: 'POST' }),
  listAudit: () => request('/api/audit'),
  simulate: (scenario) => request(`/api/simulate/${scenario}`, { method: 'POST' }),
  mitreMatrix: () => request('/api/mitre/matrix'),
  lookupIp: (ip) => request(`/api/threat-intel/${encodeURIComponent(ip)}`),
};
