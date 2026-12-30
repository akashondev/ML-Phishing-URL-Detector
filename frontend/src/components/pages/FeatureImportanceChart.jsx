import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, Cell, CartesianGrid } from "recharts";
import { SlidersHorizontal } from "lucide-react";
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from "../Card";
import { Badge } from "../Badge";

export function FeatureImportanceChart({
  displayedFeatures,
  normalizedFeatures,
  topFeature,
  top3Sum,
  nFeatures,
  featureView,
  setFeatureView,
}) {
  return (
    <Card className="flex flex-col justify-between">
      <CardHeader>
        <div className="flex items-start sm:items-center justify-between gap-2">
          <div>
            <CardTitle className="flex items-center gap-2">
              <SlidersHorizontal className="w-4 h-4 sm:w-5 sm:h-5 text-[#195742] shrink-0" />
              <span>D. Feature Importance Ranking</span>
            </CardTitle>
            <CardDescription>Relative Gini weights for all {nFeatures} features from the trained Random Forest</CardDescription>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <div className="inline-flex items-center p-0.5 rounded-lg bg-[#F5F5F5] border border-[#E8ECEB] text-xs">
              <button
                type="button"
                onClick={() => setFeatureView("top10")}
                className={`px-2 py-0.5 rounded-md font-medium transition-colors ${
                  featureView === "top10"
                    ? "bg-white text-[#195742] font-semibold shadow-xs"
                    : "text-[#73787C] hover:text-[#202522]"
                }`}
              >
                Top 10
              </button>
              <button
                type="button"
                onClick={() => setFeatureView("all")}
                className={`px-2 py-0.5 rounded-md font-medium transition-colors ${
                  featureView === "all"
                    ? "bg-white text-[#195742] font-semibold shadow-xs"
                    : "text-[#73787C] hover:text-[#202522]"
                }`}
              >
                All ({nFeatures})
              </button>
            </div>
            <Badge variant="neutral" className="shrink-0 text-[11px]">{nFeatures} Features</Badge>
          </div>
        </div>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className={`w-full ${featureView === "all" ? "h-88 sm:h-96 overflow-y-auto pr-1" : "h-88 sm:h-96"}`}>
          <div style={{ height: featureView === "all" ? `${normalizedFeatures.length * 28}px` : "100%", width: "100%" }}>
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={displayedFeatures} layout="vertical" margin={{ top: 5, right: 30, left: 15, bottom: 5 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#E8ECEB" horizontal={false} />
                <XAxis type="number" domain={[0, 45]} tick={{ fill: "#73787C", fontSize: 12 }} axisLine={{ stroke: "#E8ECEB" }} tickLine={false} tickFormatter={(v) => `${v}%`} />
                <YAxis type="category" dataKey="name" tick={{ fill: "#202522", fontSize: 11, fontWeight: 500 }} axisLine={{ stroke: "#E8ECEB" }} tickLine={false} width={150} />
                <Tooltip
                  cursor={{ fill: "#F5F5F5", opacity: 0.6 }}
                  content={({ active, payload }) => {
                    if (!active || !payload?.length) return null;
                    const d = payload[0].payload;
                    return (
                      <div className="p-3 bg-white rounded-lg border border-[#E8ECEB] shadow-sm text-[13px] min-w-[190px]">
                        <div className="flex items-center justify-between gap-2 pb-1.5 border-b border-[#F5F5F5]">
                          <span className="font-semibold text-[#202522]">{d.name}</span>
                          {d.isTop && (
                            <span className="text-[10px] uppercase font-bold text-[#195742] bg-[#F0FDFA] px-1.5 py-0.5 rounded-xs border border-[#CCFBF1]">Top Feature</span>
                          )}
                        </div>
                        <div className="pt-1.5 flex justify-between text-xs text-[#73787C]">
                          <span>Gini Importance:</span>
                          <span className="font-mono font-bold" style={{ color: d.color }}>{d.displayPct}</span>
                        </div>
                      </div>
                    );
                  }}
                />
                <Bar dataKey="percentage" radius={[0, 4, 4, 0]} barSize={14} animationDuration={400}>
                  {displayedFeatures.map((e, i) => <Cell key={`f-${i}`} fill={e.color} />)}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
        <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-2 pt-3 border-t border-[#F5F5F5] text-xs">
          <div className="flex items-center gap-4">
            <div className="flex items-center gap-1.5">
              <span className="w-3 h-3 rounded-xs bg-[#195742] shrink-0" />
              <span className="text-[#202522] font-medium text-[13px]">Top Feature ({topFeature.name}: {topFeature.displayPct})</span>
            </div>
            <div className="flex items-center gap-1.5">
              <span className="w-3 h-3 rounded-xs bg-[#8FA89B] shrink-0" />
              <span className="text-[#73787C] font-medium text-[13px]">Other Features</span>
            </div>
          </div>
          <span className="text-[12px] text-[#73787C]">Top 3 features account for {top3Sum.toFixed(2)}% of predictive power</span>
        </div>
      </CardContent>
    </Card>
  );
}
