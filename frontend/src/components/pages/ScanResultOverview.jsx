import { AlertTriangle, CheckCircle2, ShieldAlert } from "lucide-react";
import { Card } from "../Card";

export function ScanResultOverview({ result }) {
  const isPhishing = Boolean(result?.is_phishing);
  const confidence = Math.max(0, Math.min(100, Number(result?.confidence) || 0));
  const tone = isPhishing
    ? { text: "text-[#B93832]", panel: "bg-[#FFF2F0]", border: "border-[#F4CDC8]", bar: "bg-[#B93832]" }
    : { text: "text-[#195742]", panel: "bg-[#F0FDFA]", border: "border-[#CCFBF1]", bar: "bg-[#195742]" };

  return (
    <Card className="min-w-0 space-y-3.5 p-4 sm:p-5">
        <div className="flex items-center gap-2 text-[11px] font-semibold uppercase tracking-wide text-[#73787C]">
          {isPhishing
            ? <ShieldAlert className="h-4 w-4 text-[#B93832]" />
            : <CheckCircle2 className="h-4 w-4 text-[#195742]" />}
          Machine learning prediction
        </div>

        <div>
          <h2 className={`text-2xl font-bold ${tone.text}`}>
            {isPhishing ? "Likely phishing" : "Likely legitimate"}
          </h2>
          <p className="mt-1 text-xs text-[#73787C]">
            {isPhishing ? "Review this URL carefully before opening it." : "The model found fewer signs commonly associated with phishing."}
          </p>
        </div>

        <div className={`space-y-2 rounded-lg border p-3 ${tone.panel} ${tone.border}`}>
          <div className="flex items-center justify-between gap-3">
            <span className="text-xs font-semibold text-[#202522]">Confidence level</span>
            <span className={`font-mono text-sm font-bold ${tone.text}`}>{confidence.toFixed(2)}%</span>
          </div>
          <div
            role="progressbar"
            aria-label="Model confidence level"
            aria-valuemin={0}
            aria-valuemax={100}
            aria-valuenow={confidence}
            className="h-1.5 overflow-hidden rounded-full bg-white/80"
          >
            <div className={`h-full rounded-full ${tone.bar}`} style={{ width: `${confidence}%` }} />
          </div>
        </div>

        <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-1.5 border-t border-[#F0F2F1] pt-3 text-xs">
          <dt className="text-[#73787C]">Domain</dt>
          <dd className="truncate text-right font-mono text-[#202522]">{result.domain || "Unavailable"}</dd>
          <dt className="text-[#73787C]">TLD</dt>
          <dd className="text-right font-mono text-[#202522]">{result.tld ? `.${result.tld}` : "Unavailable"}</dd>
          <dt className="text-[#73787C]">URL</dt>
          <dd className="overflow-x-auto whitespace-nowrap text-right font-mono text-[#202522]" title={result.url}>{result.url || "Unavailable"}</dd>
        </dl>

        {(result.heuristic_reason || result.warning) && (
          <div className="flex items-start gap-2 rounded-lg border border-amber-200 bg-amber-50 p-2.5 text-xs text-amber-900">
            <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
            <span>{result.heuristic_reason || result.warning}</span>
          </div>
        )}
    </Card>
  );
}
