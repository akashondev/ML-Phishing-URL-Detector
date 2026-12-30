import { clsx } from "clsx";
import { twMerge } from "tailwind-merge";

const STORAGE_KEY = "phishing_detector_scan_history_v1";

export function cn(...inputs) {
  return twMerge(clsx(inputs));
}

export function getScanHistory() {
  try {
    const items = JSON.parse(localStorage.getItem(STORAGE_KEY));
    return Array.isArray(items) ? items : [];
  } catch {
    return [];
  }
}

export function saveScan(scanResult) {
  try {
    const history = getScanHistory();
    const newEntry = {
      id: `scan_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`,
      url: scanResult.url,
      is_phishing: Boolean(scanResult.is_phishing),
      label: scanResult.label || (scanResult.is_phishing ? "PHISHING" : "LEGITIMATE"),
      confidence: typeof scanResult.confidence === "number" ? scanResult.confidence : 0,
      page_fetched: scanResult.page_fetched ?? true,
      warning: scanResult.warning || null,
      virustotal: scanResult.virustotal || null,
      timestamp: new Date().toISOString(),
    };
    const updated = [newEntry, ...history].slice(0, 100);
    localStorage.setItem(STORAGE_KEY, JSON.stringify(updated));
    window.dispatchEvent(new CustomEvent("scanHistoryUpdated", { detail: updated }));
    return newEntry;
  } catch (err) {
    console.error("Failed to save scan to localStorage", err);
    return null;
  }
}

export function clearScanHistory() {
  try {
    localStorage.removeItem(STORAGE_KEY);
    window.dispatchEvent(new CustomEvent("scanHistoryUpdated", { detail: [] }));
  } catch (err) {
    console.error("Failed to clear scan history", err);
  }
}
