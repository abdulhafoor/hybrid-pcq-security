const API_BASE = "http://localhost:8000/api";

async function request(endpoint) {
  const response = await fetch(`${API_BASE}${endpoint}`);

  if (!response.ok) {
    throw new Error(`API error ${response.status}: ${endpoint}`);
  }

  return response.json();
}

export const getOverview = () => request("/overview");
export const getBenchmarks = () => request("/benchmarks");
export const getExperiments = () => request("/experiments");
export const getAssurance = () => request("/assurance");
export const getEvidence = () => request("/evidence/verify");
export const getReports = () => request("/reports");

export const previewReport = (path) =>
  request(`/reports/preview?path=${encodeURIComponent(path)}`);

export async function downloadReport(path) {
  const response = await fetch(
    `${API_BASE}/reports/download?path=${encodeURIComponent(path)}`
  );

  if (!response.ok) {
    throw new Error(`Download failed: ${response.status}`);
  }

  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");

  link.href = url;
  link.download = path.split("/").pop();
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

export const getEvidenceEntries = (q = "", offset = 0, limit = 10) => {
  const params = new URLSearchParams({
    q,
    offset: String(offset),
    limit: String(limit),
  });
  return request(`/evidence/entries?${params.toString()}`);
};

export const inspectEvidence = (path) =>
  request(`/evidence/inspect?path=${encodeURIComponent(path)}`);


export const getML = () => request("/ml");

export const getHealth = () => request("/health");

// Phase 14 — Feature Set C ML inference
export async function predictML(features) {
  const response = await fetch(`${API_BASE}/ml/predict`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json"
    },
    body: JSON.stringify({ features })
  });

  const payload = await response.json();

  if (!response.ok) {
    throw new Error(payload.detail || `ML prediction failed: ${response.status}`);
  }

  return payload.result;
}
