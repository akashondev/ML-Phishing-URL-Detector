import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, Cell, CartesianGrid } from "recharts";
import { BarChart3 } from "lucide-react";
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from "../Card";
import { Badge } from "../Badge";

export function DatasetDistributionChart({ datasetChartData, totalDatasetSize, legitDatasetSize, phishDatasetSize }) {
  return (
    <Card className="flex flex-col justify-between">
      <CardHeader>
        <div className="flex items-start sm:items-center justify-between gap-2">
          <div>
            <CardTitle className="flex items-center gap-2">
              <BarChart3 className="w-4 h-4 sm:w-5 sm:h-5 text-[#195742] shrink-0" />
              <span>A. Dataset Distribution</span>
            </CardTitle>
            <CardDescription>
              Comparison of legitimate vs. phishing URLs in the {totalDatasetSize.toLocaleString()}-sample dataset
            </CardDescription>
          </div>
          <Badge variant="neutral" className="shrink-0 text-[11px]">Ground Truth</Badge>
        </div>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="h-68 sm:h-72 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={datasetChartData} margin={{ top: 20, right: 20, left: 5, bottom: 5 }}>
              <CartesianGrid strokeDasharray="3 3" stroke="#E8ECEB" vertical={false} />
              <XAxis dataKey="category" tick={{ fill: "#202522", fontSize: 13, fontWeight: 500 }} axisLine={{ stroke: "#E8ECEB" }} tickLine={false} />
              <YAxis tick={{ fill: "#73787C", fontSize: 12 }} axisLine={{ stroke: "#E8ECEB" }} tickLine={false} tickFormatter={(v) => `${(v / 1000).toFixed(0)}k`} width={40} />
              <Tooltip
                cursor={{ fill: "#F5F5F5", opacity: 0.6 }}
                content={({ active, payload }) => {
                  if (!active || !payload?.length) return null;
                  const d = payload[0].payload;
                  return (
                    <div className="p-3 bg-white rounded-lg border border-[#E8ECEB] shadow-sm text-[13px] min-w-[170px]">
                      <div className="flex items-center gap-2 font-semibold text-[#202522] pb-1.5 border-b border-[#F5F5F5]">
                        <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: d.color }} />
                        <span>{d.category}</span>
                      </div>
                      <div className="pt-1.5 space-y-1 text-xs">
                        <div className="flex justify-between text-[#73787C]">
                          <span>URL Count:</span>
                          <span className="font-mono font-bold text-[#202522]">{d.count.toLocaleString()}</span>
                        </div>
                        <div className="flex justify-between text-[#73787C]">
                          <span>Dataset Share:</span>
                          <span className="font-mono font-bold text-[#202522]">{d.percentage}</span>
                        </div>
                      </div>
                    </div>
                  );
                }}
              />
              <Bar dataKey="count" radius={[6, 6, 0, 0]} maxBarSize={64} animationDuration={400}>
                {datasetChartData.map((e, i) => <Cell key={`d-${i}`} fill={e.color} />)}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
        <div className="grid grid-cols-2 gap-3 pt-3 border-t border-[#F5F5F5]">
          <div className="p-3 rounded-lg bg-[#F0FDFA] border border-[#CCFBF1] flex items-center justify-between">
            <div className="flex items-center gap-2.5 min-w-0">
              <span className="w-3 h-3 rounded-xs bg-[#195742] shrink-0" />
              <div className="min-w-0">
                <span className="text-[13px] font-semibold text-[#195742] block truncate">Legitimate</span>
                <span className="text-[12px] text-[#73787C] block">{((legitDatasetSize / totalDatasetSize) * 100).toFixed(1)}% share</span>
              </div>
            </div>
            <span className="font-mono font-bold text-sm sm:text-base text-[#195742] shrink-0">{legitDatasetSize.toLocaleString()}</span>
          </div>
          <div className="p-3 rounded-lg bg-red-50/40 border border-red-100 flex items-center justify-between">
            <div className="flex items-center gap-2.5 min-w-0">
              <span className="w-3 h-3 rounded-xs bg-[#D9534F] shrink-0" />
              <div className="min-w-0">
                <span className="text-[13px] font-semibold text-[#D9534F] block truncate">Phishing</span>
                <span className="text-[12px] text-[#73787C] block">{((phishDatasetSize / totalDatasetSize) * 100).toFixed(1)}% share</span>
              </div>
            </div>
            <span className="font-mono font-bold text-sm sm:text-base text-[#D9534F] shrink-0">{phishDatasetSize.toLocaleString()}</span>
          </div>
        </div>
      </CardContent>
    </Card>
  );
}
