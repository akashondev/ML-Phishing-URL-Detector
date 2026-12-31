import { useEffect, useRef, useState } from "react";
import { AlertCircle, Link2, LoaderCircle } from "lucide-react";
import { fetchVirusTotal, INVALID_URL_MESSAGE, normalizeInputUrl, scanUrl } from "../api";
import { saveScan, getScanHistory } from "../utils";
import { Card } from "../components/Card";
import { Button } from "../components/Button";
import { ScanResultOverview } from "../components/pages/ScanResultOverview";
import { SignalBreakdown } from "../components/pages/SignalBreakdown";
import { VirusTotalCard } from "../components/pages/VirusTotalCard";
import { HomeBentoGrid } from "../components/pages/HomeBentoGrid";

export function Home() {
  const [url, setUrl] = useState("");
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [virusTotalLoading, setVirusTotalLoading] = useState(false);
  const [error, setError] = useState("");
  const [validationError, setValidationError] = useState("");
  const [recentScans, setRecentScans] = useState([]);
  const scanIdRef = useRef(0);

  useEffect(() => {
    setRecentScans(getScanHistory().slice(0, 5));
    const handleUpdate = (event) => setRecentScans(event.detail.slice(0, 5));
    window.addEventListener("scanHistoryUpdated", handleUpdate);
    return () => window.removeEventListener("scanHistoryUpdated", handleUpdate);
  }, []);

  const handleSubmit = async (event) => {
    event.preventDefault();
    const targetUrl = normalizeInputUrl(url);
    if (!targetUrl) {
      scanIdRef.current += 1;
      setResult(null);
      setLoading(false);
      setVirusTotalLoading(false);
      setError("");
      setValidationError(INVALID_URL_MESSAGE);
      return;
    }
    if (loading) return;

    const scanId = ++scanIdRef.current;
    setError("");
    setValidationError("");
    setResult(null);
    setLoading(true);
    setVirusTotalLoading(false);

    try {
      const prediction = await scanUrl(targetUrl);
      if (scanId !== scanIdRef.current) return;

      setResult(prediction);
      setLoading(false);
      saveScan(prediction);
      setVirusTotalLoading(true);

      fetchVirusTotal(targetUrl)
        .then((virustotal) => {
          if (scanId === scanIdRef.current) {
            setResult((current) => current ? { ...current, virustotal } : current);
          }
        })
        .catch(() => {
          if (scanId === scanIdRef.current) {
            setResult((current) => current
              ? { ...current, virustotal: { available: false, status: "unavailable", message: "VirusTotal could not be reached." } }
              : current);
          }
        })
        .finally(() => {
          if (scanId === scanIdRef.current) setVirusTotalLoading(false);
        });
    } catch (scanError) {
      if (scanId !== scanIdRef.current) return;
      setError(scanError.message || "Could not reach the prediction server.");
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6 animate-fade-in text-[#202522]">
      <section className="mx-auto max-w-4xl space-y-4 py-2 text-center">
        <span className="inline-flex items-center gap-2 rounded-full border border-[#CCFBF1] bg-[#F0FDFA] px-3 py-1 text-xs font-semibold text-[#195742]">
          <span className="h-1.5 w-1.5 rounded-full bg-[#195742]" />
          URL threat check
        </span>
        <h1 className="text-3xl font-bold tracking-tight sm:text-4xl lg:text-[42px]">Detect Phishing URLs in Real Time</h1>
        <p className="mx-auto max-w-2xl text-sm leading-relaxed text-[#73787C] sm:text-base">
          Scan a link for suspicious URL patterns, get a clear machine learning prediction, then review VirusTotal separately.
        </p>

        <Card className="mx-auto mt-6 max-w-4xl p-4 text-left sm:p-6">
          <form onSubmit={handleSubmit} className="space-y-3">
            <label htmlFor="url-to-scan" className="block text-sm font-semibold">Check a website link</label>
            <div className="flex flex-col gap-2 sm:flex-row">
              <div className="relative min-w-0 flex-1">
                <Link2 className="absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[#73787C]" aria-hidden="true" />
                <input
                  id="url-to-scan"
                  type="text"
                  value={url}
                  onChange={(event) => {
                    setUrl(event.target.value);
                    if (validationError) setValidationError("");
                    if (error) setError("");
                  }}
                  placeholder="Paste a URL to scan"
                  aria-invalid={Boolean(validationError)}
                  aria-describedby={validationError ? "url-validation-error" : undefined}
                  className={`w-full rounded-lg border bg-[#F5F5F5] py-3 pl-10 pr-4 text-sm outline-none transition focus:bg-white focus:ring-2 focus:ring-[#195742]/10 ${validationError ? "border-[#D9534F] focus:border-[#D9534F]" : "border-[#E8ECEB] focus:border-[#195742]"}`}
                />
              </div>
              <Button type="submit" size="lg" loading={loading} disabled={loading} className="w-full px-6 sm:w-auto">
                {loading ? "Analyzing…" : "Scan URL"}
              </Button>
            </div>
            {validationError && (
              <p id="url-validation-error" role="alert" className="text-xs font-medium text-[#D9534F]">
                {validationError}
              </p>
            )}
            <p className="text-xs text-[#73787C]">The ML prediction appears first. VirusTotal is checked separately and does not change it.</p>
          </form>
        </Card>

        {error && (
          <div role="alert" className="mx-auto flex max-w-4xl items-start gap-3 rounded-xl border border-red-200 bg-white p-4 text-left text-sm">
            <AlertCircle className="mt-0.5 h-5 w-5 shrink-0 text-[#D9534F]" />
            <div><p className="font-semibold">Scan error</p><p className="mt-0.5 text-[#73787C]">{error}</p></div>
          </div>
        )}
      </section>

      {loading && (
        <section className="grid grid-cols-1 items-start gap-4 animate-fade-in lg:items-stretch lg:grid-cols-[minmax(0,0.9fr)_minmax(0,1.1fr)]">
          <Card className="flex min-w-0 items-center gap-3 border-[#CCFBF1] p-4 text-sm text-[#195742]">
            <LoaderCircle className="h-5 w-5 shrink-0 animate-spin" />
            <span>Analyzing the URL with the machine learning model…</span>
          </Card>
          <SignalBreakdown loading />
        </section>
      )}

      {result && !loading && (
        <section aria-live="polite" className="grid grid-cols-1 items-start gap-4 animate-fade-in lg:items-stretch lg:grid-cols-[minmax(0,0.9fr)_minmax(0,1.1fr)]">
          <div className="grid min-w-0 content-start gap-4">
            <ScanResultOverview result={result} />
            <VirusTotalCard result={result.virustotal} loading={virusTotalLoading} />
          </div>
          <SignalBreakdown signals={result.signals} />
        </section>
      )}

      <HomeBentoGrid recentScans={recentScans} />
    </div>
  );
}
