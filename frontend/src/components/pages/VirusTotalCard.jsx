import { ExternalLink, ShieldCheck } from "lucide-react";
import { Card } from "../Card";
import { Badge } from "../Badge";

const categories = [
  { key: "malicious", label: "Malicious", color: "bg-[#D9534F]" },
  { key: "suspicious", label: "Suspicious", color: "bg-[#D89A24]" },
  { key: "harmless", label: "Harmless", color: "bg-[#195742]" },
  { key: "undetected", label: "Undetected", color: "bg-[#D9DEDC]" },
];

export function VirusTotalCard({ result, loading = false, className = "" }) {
  const stats = result?.stats || {};
  const counts = Object.fromEntries(categories.map(({ key }) => [key, Number(stats[key]) || 0]));
  const analyzed = categories.reduce((sum, { key }) => sum + counts[key], 0);
  const total = Number(result?.total_engines) || analyzed;
  const detections = counts.malicious + counts.suspicious;
  const reportUrl = result?.permalink?.startsWith("https://www.virustotal.com/")
    ? result.permalink
    : null;
  const completed = result?.status === "completed" && total > 0;
  const segments = categories.map(({ key, label, color }) => ({ key, label, color, width: total ? (counts[key] / total) * 100 : 0 }));

  let status = { label: "Unavailable", variant: "neutral" };
  if (loading) status = { label: "Checking", variant: "neutral" };
  else if (completed) status = detections
    ? { label: "Engines flagged", variant: "phishing" }
    : { label: "No detections", variant: "legitimate" };
  else if (result?.status === "not_found") status = { label: "Not analyzed", variant: "neutral" };
  else if (["not_configured", "no_api_key"].includes(result?.status)) status = { label: "Not configured", variant: "neutral" };

  return (
    <Card className={`w-full max-w-xl space-y-3.5 p-4 sm:p-5 ${className}`}>
      <div className="flex items-center justify-between gap-3">
        <div className="flex min-w-0 items-center gap-2">
          <ShieldCheck className="h-4 w-4 shrink-0 text-[#195742]" aria-hidden="true" />
          <h3 className="text-sm font-semibold">VirusTotal</h3>
        </div>
        <Badge variant={status.variant}>{status.label}</Badge>
      </div>

      {loading ? (
        <p className="text-sm text-[#73787C]" role="status">Checking security vendors…</p>
      ) : completed ? (
        <>
          <div className="flex items-end gap-2">
            <span className="text-3xl font-bold leading-none tracking-tight">{detections} / {total}</span>
            <span className="pb-0.5 text-xs text-[#73787C]">flagged</span>
          </div>
          <p className="text-xs text-[#73787C]">Security vendors flagged this URL.</p>

          <div className="flex h-2 w-full overflow-hidden rounded-full bg-[#EEF0EF]" role="img" aria-label={`${counts.malicious} malicious, ${counts.suspicious} suspicious, ${counts.harmless} harmless, ${counts.undetected} undetected out of ${total} vendors`}>
            {segments.map(({ key, color, width }) => width > 0 && (
              <span key={key} className={`${color} h-full`} style={{ width: `${width}%` }} />
            ))}
          </div>

          <div className="grid grid-cols-2 gap-x-5 gap-y-2">
            {categories.map(({ key, label, color }) => (
              <div key={key} className="flex min-w-0 items-center justify-between gap-2 text-xs">
                <span className="flex min-w-0 items-center gap-1.5 text-[#73787C]">
                  <span className={`h-2 w-2 shrink-0 rounded-full ${color}`} />{label}
                </span>
                <span className="font-semibold tabular-nums">{counts[key]}</span>
              </div>
            ))}
          </div>
        </>
      ) : (
        <p className="text-xs leading-relaxed text-[#73787C]">
          {result?.message || "VirusTotal results are unavailable for this scan."}
        </p>
      )}

      {reportUrl && (
        <a href={reportUrl} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 border-t border-[#E8ECEB] pt-3 text-xs font-semibold text-[#195742] hover:underline">
          View full report on VirusTotal <ExternalLink className="h-3 w-3" aria-hidden="true" />
        </a>
      )}
    </Card>
  );
}
