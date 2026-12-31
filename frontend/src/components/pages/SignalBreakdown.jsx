import { AlertTriangle, Check, Minus } from "lucide-react";
import { Card } from "../Card";

const SIGNAL_ORDER = [
  "IsHTTPS",
  "IsDomainIP",
  "HasAtSymbol",
  "HasObfuscation",
  "IsShortenedURL",
  "HasSuspiciousWords",
  "NoOfSubDomain",
  "URLLength",
  "HasPort",
  "IsTyposquatSuspected",
];

export function SignalBreakdown({ signals, loading = false, className = "" }) {
  const byName = new Map((Array.isArray(signals) ? signals : []).map((signal) => [signal.name, signal]));
  const rows = SIGNAL_ORDER.map((name) => byName.get(name)).filter(Boolean);

  return (
    <Card className={`min-w-0 p-3 sm:p-4 lg:flex lg:h-full lg:flex-col ${className}`}>
      <div className="mb-2 flex shrink-0 items-center justify-between gap-3 border-b border-[#F0F2F1] pb-2">
        <h3 className="font-mono text-xs font-semibold tracking-wide text-[#195742]">// signal breakdown</h3>
        <span className="font-mono text-[10px] text-[#73787C]">10 URL FEATURES</span>
      </div>

      {loading ? (
        <p className="py-3 font-mono text-xs text-[#73787C]">Reading URL indicators…</p>
      ) : rows.length === SIGNAL_ORDER.length ? (
        <ul className="lg:flex lg:flex-1 lg:flex-col lg:justify-between">
          {rows.map((signal) => {
            const numeric = signal.name === "NoOfSubDomain" || signal.name === "URLLength";
            const Icon = signal.risky ? AlertTriangle : numeric ? Minus : Check;
            const iconTone = signal.risky ? "text-[#D9534F]" : numeric ? "text-[#9AA19D]" : "text-[#195742]";

            return (
              <li key={signal.name} className="flex min-h-7 min-w-0 items-center justify-between gap-3 border-b border-[#F0F2F1] py-1">
                <span className="min-w-0 text-[11px] text-[#73787C]">{signal.label}</span>
                <span className="flex shrink-0 items-center gap-1.5 font-mono text-[11px] text-[#202522]">
                  <Icon aria-hidden="true" className={`h-3.5 w-3.5 ${iconTone}`} />
                  {signal.value}
                </span>
              </li>
            );
          })}
        </ul>
      ) : (
        <p className="py-3 text-xs text-[#73787C]" role="status">
          Signal data is unavailable for this scan.
        </p>
      )}
    </Card>
  );
}
