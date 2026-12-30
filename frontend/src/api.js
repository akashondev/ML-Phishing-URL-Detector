import { API_URL } from "./config";

export const INVALID_URL_MESSAGE = "Please enter a valid website URL.";

export function normalizeInputUrl(value) {
  const input = (value || "").trim();
  if (!input || /\s|[\\\u0000-\u001f\u007f]/.test(input)) return "";

  const hasHttpProtocol = /^https?:\/\//i.test(input);
  const hasUnsupportedProtocol = /^[a-z][a-z\d+.-]*:\/\//i.test(input) && !hasHttpProtocol;
  if (hasUnsupportedProtocol || (/^https?:/i.test(input) && !hasHttpProtocol)) return "";

  try {
    const normalized = hasHttpProtocol ? input : `https://${input}`;
    const parsed = new URL(normalized);
    if (!["http:", "https:"].includes(parsed.protocol) || !parsed.hostname) return "";

    const hostname = parsed.hostname.toLowerCase().replace(/\.$/, "");
    const isIpv6 = hostname.startsWith("[") && hostname.endsWith("]");
    const isIpv4 = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(hostname);
    if (!isIpv6 && !isIpv4) {
      if (hostname !== "localhost") {
        const labels = hostname.split(".");
        if (labels.length < 2 || labels.some((label) =>
          label.length > 63 || !/^[a-z\d](?:[a-z\d-]*[a-z\d])?$/i.test(label)
        ) || !/^[a-z\d-]+$/i.test(labels.at(-1)) || /^\d+$/.test(labels.at(-1))) return "";
      }
    }

    return normalized;
  } catch {
    return "";
  }
}

async function postJson(path, payload, label) {
  if (!API_URL) throw new Error("Backend API URL is not configured.");
  const response = await fetch(`${API_URL}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });

  if (!response.ok) {
    const data = await response.json().catch(() => ({}));
    throw new Error(data.detail || data.error || `${label} error (${response.status})`);
  }

  return response.json();
}

export function scanUrl(rawUrl) {
  const url = normalizeInputUrl(rawUrl);
  if (!url) throw new Error(INVALID_URL_MESSAGE);
  return postJson("/api/scan", { url }, "Scan");
}

export function fetchVirusTotal(rawUrl) {
  const url = normalizeInputUrl(rawUrl);
  if (!url) throw new Error(INVALID_URL_MESSAGE);
  return postJson("/api/virustotal", { url }, "VirusTotal");
}

export async function fetchModelInsights() {
  if (!API_URL) throw new Error("Backend API URL is not configured.");
  const response = await fetch(`${API_URL}/api/model-insights`);
  if (!response.ok) throw new Error(`Failed to fetch model insights (${response.status})`);
  return response.json();
}
