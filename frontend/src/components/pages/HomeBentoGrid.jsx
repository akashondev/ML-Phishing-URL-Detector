import { Link } from "react-router-dom";
import { ArrowRight, Clock } from "lucide-react";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "../Card";
import { Badge } from "../Badge";
import { VERIFIED_INSIGHTS } from "../../config";

export function HomeBentoGrid({ recentScans = [] }) {
  const modelStats = [
    { label: "Architecture", value: "Random Forest" },
    { label: "Test accuracy", value: `${(VERIFIED_INSIGHTS.testing_metrics.accuracy * 100).toFixed(2)}%`, accent: true },
    { label: "Dataset", value: `${VERIFIED_INSIGHTS.total_dataset_size.toLocaleString()} URLs` },
    { label: "Features", value: `${VERIFIED_INSIGHTS.n_features} signals` },
  ];

  return (
    <section className="grid grid-cols-1 gap-4 md:grid-cols-2">
      <Card>
        <CardHeader className="flex items-center justify-between gap-3">
          <div>
            <CardTitle>Recent Scans</CardTitle>
            <CardDescription>Latest checks saved in this browser</CardDescription>
          </div>
          <Badge variant="neutral" className="shrink-0">
            <Clock className="mr-1 h-3 w-3" /> Session
          </Badge>
        </CardHeader>
        <CardContent className="space-y-2">
          {recentScans.length ? recentScans.slice(0, 5).map((scan) => (
            <div key={scan.id} className="flex min-w-0 items-center justify-between gap-3 rounded-lg border border-[#E8ECEB] bg-[#F5F5F5] p-3">
              <div className="min-w-0">
                <p className="truncate font-mono text-xs text-[#202522]">{scan.url}</p>
                <p className="mt-1 text-[11px] text-[#73787C]">
                  {new Date(scan.timestamp).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}
                </p>
              </div>
              <Badge variant={scan.is_phishing ? "phishing" : "legitimate"} className="shrink-0">
                {scan.is_phishing ? "Phishing" : "Legitimate"}
              </Badge>
            </div>
          )) : (
            <div className="rounded-lg border border-dashed border-[#E8ECEB] bg-[#F5F5F5] px-4 py-8 text-center">
              <p className="text-sm font-medium text-[#202522]">No recent scans</p>
              <p className="mt-1 text-xs text-[#73787C]">Scanned URLs will appear here.</p>
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="flex items-center justify-between gap-3">
          <div>
            <CardTitle>Model Summary</CardTitle>
            <CardDescription>Classifier and dataset at a glance</CardDescription>
          </div>
          <Link to="/model-insights" className="inline-flex shrink-0 items-center gap-1 text-xs font-semibold text-[#195742] hover:underline">
            Model insights <ArrowRight className="h-3.5 w-3.5" />
          </Link>
        </CardHeader>
        <CardContent>
          <dl className="grid grid-cols-2 gap-2">
            {modelStats.map(({ label, value, accent }) => (
              <div key={label} className="min-w-0 rounded-lg border border-[#E8ECEB] bg-[#F5F5F5] p-3">
                <dt className="text-[10px] font-medium uppercase tracking-wide text-[#73787C]">{label}</dt>
                <dd className={`mt-1 break-words text-sm font-semibold ${accent ? "text-[#195742]" : "text-[#202522]"}`}>{value}</dd>
              </div>
            ))}
          </dl>
          <p className="mt-3 text-xs leading-relaxed text-[#73787C]">
            The prediction is generated from URL signals. VirusTotal is shown separately.
          </p>
        </CardContent>
      </Card>
    </section>
  );
}
