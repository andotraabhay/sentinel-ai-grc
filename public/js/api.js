// Lightweight REST API & SSE client for SentinelAI

async function request(path, options = {}) {
  const res = await fetch(path, {
    headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
    ...options,
  });
  const text = await res.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = { raw: text };
  }
  if (!res.ok) {
    throw new Error(data?.error || `HTTP ${res.status}`);
  }
  return data;
}

export const api = {
  bootstrap: () => request('/api/bootstrap'),
  summary: () => request('/api/summary'),
  risks: (params = {}) => {
    const qs = new URLSearchParams(Object.entries(params).filter(([, v]) => v)).toString();
    return request(`/api/risks${qs ? `?${qs}` : ''}`);
  },
  previewRisk: (payload) => request('/api/risks/preview', { method: 'POST', body: JSON.stringify(payload) }),
  createRisk: (payload) => request('/api/risks', { method: 'POST', body: JSON.stringify(payload) }),
  updateRisk: (id, payload) => request(`/api/risks/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify(payload) }),
  deleteRisk: (id) => request(`/api/risks/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  generateRisks: (payload) => request('/api/risks/generate', { method: 'POST', body: JSON.stringify(payload) }),
  executiveSummary: () => request('/api/risks/executive-summary', { method: 'POST' }),
  scan: (payload) => request('/api/scan', { method: 'POST', body: JSON.stringify(payload) }),
  askGeminiScan: (content) => request('/api/scan/gemini', { method: 'POST', body: JSON.stringify({ content }) }),
  triageAlert: (id, action) => request(`/api/alerts/${encodeURIComponent(id)}/${action}`, { method: 'POST' }),
  addRule: (payload) => request('/api/rules', { method: 'POST', body: JSON.stringify(payload) }),
  updateRule: (id, payload) => request(`/api/rules/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify(payload) }),
  deleteRule: (id) => request(`/api/rules/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  toggleMonitor: (running) => request('/api/monitor/toggle', { method: 'POST', body: JSON.stringify({ running }) }),
  agentChat: (message) => request('/api/agent/chat', { method: 'POST', body: JSON.stringify({ message }) }),
  clearChat: () => request('/api/agent/chat', { method: 'DELETE' }),
  report: () => request('/api/report'),
  updateSettings: (payload) => request('/api/settings', { method: 'PATCH', body: JSON.stringify(payload) }),
  resetData: () => request('/api/reset', { method: 'POST' }),
};
