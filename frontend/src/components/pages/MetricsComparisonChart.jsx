import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, Legend, CartesianGrid } from "recharts";
import { TrendingUp } from "lucide-react";
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from "../Card";
import { Badge } from "../Badge";
import { PALETTE } from "../../config";

const toPct = (val) => {
  if (val == null) return null;
  const num = typeof val === "number" ? val : parseFloat(val);
  return isNaN(num) ? null : num <= 1 && num > 0 ? num * 100 : num;
};

export function MetricsComparisonChart({ metricsChartData, trainSize, testSize, test }) {
  const forestColor = PALETTE.forest;
  const sageColor = PALETTE.testingSage || "#5B8276";

  return (
    <Card className="flex flex-col justify-between">
      <CardHeader>
        <div className="flex items-start sm:items-center justify-between gap-2">
          <div>
            <CardTitle className="flex items-center gap-2">
              <TrendingUp className="w-4 h-4 sm:w-5 sm:h-5 text-[#195742] shrink-0" />
              <span>B. Training vs. Testing Metrics</span>
            </CardTitle>
            <CardDescription>
              80% Train ({trainSize.toLocaleString()}) vs. 20% Test ({testSize.toLocaleString()}) holdout evaluation
            </CardDescription>
          </div>
          <Badge variant="outline" className="shrink-0 text-[11px]">80/20 Split</Badge>
        </div>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="h-68 sm:h-72 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={metricsChartData} layout="vertical" margin={{ top: 10, right: 20, left: 10, bottom: 5 }} barGap={3}>
              <CartesianGrid strokeDasharray="3 3" stroke="#E8ECEB" horizontal={false} />
              <XAxis type="number" domain={[94, 100]} tick={{ fill: "#73787C", fontSize: 12 }} axisLine={{ stroke: "#E8ECEB" }} tickLine={false} tickFormatter={(v) => `${v}%`} />
              <YAxis type="category" dataKey="metric" tick={{ fill: "#202522", fontSize: 13, fontWeight: 500 }} axisLine={{ stroke: "#E8ECEB" }} tickLine={false} width={72} />
              <Tooltip
                cursor={{ fill: "#F5F5F5", opacity: 0.6 }}
                content={({ active, payload, label }) => {
                  if (!active || !payload?.length) return null;
                  return (
                    <div className="p-3 bg-white rounded-lg border border-[#E8ECEB] shadow-sm text-[13px] min-w-[180px] space-y-2">
                      <div className="font-semibold text-[#202522] pb-1 border-b border-[#F5F5F5]">{label} Metric</div>
                      {payload.map((p) => (
                        <div key={p.name} className="flex items-center justify-between gap-4 text-xs">
                          <span className="flex items-center gap-1.5 font-medium text-[#73787C]">
                            <span className="w-2.5 h-2.5 rounded-xs" style={{ backgroundColor: p.color }} />
                            {p.name}:
                          </span>
                          <span className="font-mono font-bold text-[#202522]">{p.value}%</span>
                        </div>
                      ))}
                    </div>
                  );
                }}
              />
              <Legend verticalAlign="top" align="right" iconType="rect" iconSize={10} wrapperStyle={{ fontSize: 13, paddingBottom: 8, color: "#202522" }} />
              <Bar dataKey="Training" fill={forestColor} radius={[0, 4, 4, 0]} barSize={12} animationDuration={400} />
              <Bar dataKey="Testing" fill={sageColor} radius={[0, 4, 4, 0]} barSize={12} animationDuration={400} />
            </BarChart>
          </ResponsiveContainer>
        </div>
        <div className="grid grid-cols-5 gap-2 pt-3 border-t border-[#F5F5F5] text-center">
          {[
            { label: "Accuracy", val: toPct(test.accuracy)?.toFixed(2) },
            { label: "Precision", val: toPct(test.precision)?.toFixed(2) },
            { label: "Recall", val: toPct(test.recall)?.toFixed(2) },
            { label: "F1-Score", val: toPct(test.f1 ?? test.f1_score)?.toFixed(2) },
            { label: "ROC-AUC", val: toPct(test.roc_auc)?.toFixed(2), highlight: true },
          ].map(({ label, val, highlight }) => (
            <div key={label} className={`p-2 rounded-lg border ${highlight ? "bg-[#F0FDFA] border-[#CCFBF1]" : "bg-[#F5F5F5] border-[#E8ECEB]/60"}`}>
              <span className={`text-[11px] uppercase font-mono block truncate ${highlight ? "text-[#195742] font-medium" : "text-[#73787C]"}`}>{label}</span>
              <span className={`font-mono font-bold text-xs sm:text-[13px] ${highlight ? "text-[#195742]" : "text-[#202522]"}`}>{val}%</span>
            </div>
          ))}
        </div>
      </CardContent>
    </Card>
  );
}
