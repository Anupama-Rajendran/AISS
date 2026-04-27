import axios from "axios";

const api = axios.create({
  baseURL: import.meta.env.VITE_API_URL || "",
  timeout: 120000, // 2 min — pipeline makes 3 Claude calls + RAG retrieval
});

// Scan endpoint gets extra headroom (cold-start model load on first request)
const scanApi = axios.create({
  baseURL: import.meta.env.VITE_API_URL || "",
  timeout: 180000, // 3 min
});

// Attach JWT token on every request if present
const attachToken = (config) => {
  const token = localStorage.getItem("aiss_token");
  if (token) config.headers.Authorization = `Bearer ${token}`;
  return config;
};
api.interceptors.request.use(attachToken);
scanApi.interceptors.request.use(attachToken);

// ── Scan ─────────────────────────────────────────────────────────────────────

export async function scanContent({ content, input_type }) {
  const { data } = await scanApi.post("/api/scan/", { content, input_type });
  // Persist to local history (fallback when not logged in)
  const history = JSON.parse(localStorage.getItem("aiss_scan_history") || "[]");
  history.unshift({
    scan_id: data.scan_id,
    content_preview: content.slice(0, 100),
    input_type: data.input_type,
    threat_level: data.threat_level,
    confidence_score: data.confidence_score,
    scan_timestamp: data.scan_timestamp,
  });
  localStorage.setItem("aiss_scan_history", JSON.stringify(history.slice(0, 50)));
  return data;
}

export async function getScan(scanId) {
  const { data } = await api.get(`/api/scan/${scanId}`);
  return data;
}

// ── Auth ──────────────────────────────────────────────────────────────────────

export async function register({ email, password, full_name }) {
  const { data } = await api.post("/api/auth/register", { email, password, full_name });
  return data;
}

export async function login({ email, password }) {
  const { data } = await api.post("/api/auth/login", { email, password });
  localStorage.setItem("aiss_token", data.access_token);
  return data;
}

export function logout() {
  localStorage.removeItem("aiss_token");
}

export async function getMe() {
  const { data } = await api.get("/api/auth/me");
  return data;
}

// ── History ───────────────────────────────────────────────────────────────────

export async function getHistory(page = 1, pageSize = 20) {
  const { data } = await api.get("/api/history/", { params: { page, page_size: pageSize } });
  return data;
}

export async function deleteScan(scanId) {
  await api.delete(`/api/history/${scanId}`);
}

export default api;
