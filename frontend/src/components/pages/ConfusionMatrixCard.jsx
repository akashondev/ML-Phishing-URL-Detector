import { Grid3X3 } from "lucide-react";
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from "../Card";
import { Badge } from "../Badge";

export function ConfusionMatrixCard({ phishCaught, phishMissed, legitAlarm, legitPassed, cmTotal, totalCorrect, accuracyPct }) {
  const phishTotal = phishCaught + phishMissed;
  const legitTotal = legitAlarm + legitPassed;

  const confusionCells = [
    {
      label: "Actual Phishing",
      sub: "(Class 0)",
      items: [
        {
          code: "TP",
          tag: "Correct",
          val: phishCaught,
          sub: `${phishTotal > 0 ? ((phishCaught / phishTotal) * 100).toFixed(2) : "0.00"}% recall (Threat caught)`,
          boxClass: "bg-[#1E654C] text-white",
          tagClass: "bg-white/15 text-white/90",
          valClass: "text-white",
          subClass: "text-white/90",
        },
        {
          code: "FN",
          tag: "Missed",
          val: phishMissed,
          sub: `${phishTotal > 0 ? ((phishMissed / phishTotal) * 100).toFixed(2) : "0.00"}% missed threats`,
          boxClass: "bg-[#FEF2F2] border border-[#FECACA]",
          tagClass: "bg-red-100 text-[#D9534F]",
          valClass: "text-[#202522]",
          subClass: "text-[#73787C]",
          isError: true,
        },
      ],
    },
    {
      label: "Actual Legitimate",
      sub: "(Class 1)",
      items: [
        {
          code: "FP",
          tag: "Alarm",
          val: legitAlarm,
          sub: `${legitTotal > 0 ? ((legitAlarm / legitTotal) * 100).toFixed(2) : "0.00"}% false alarms`,
          boxClass: "bg-[#FEE2E2]/60 border border-[#FECACA]",
          tagClass: "bg-red-100 text-[#D9534F]",
          valClass: "text-[#202522]",
          subClass: "text-[#73787C]",
          isError: true,
        },
        {
          code: "TN",
          tag: "Correct",
          val: legitPassed,
          sub: `${legitTotal > 0 ? ((legitPassed / legitTotal) * 100).toFixed(2) : "0.00"}% specificity (Clean passed)`,
          boxClass: "bg-[#144635] text-white",
          tagClass: "bg-white/15 text-white/90",
          valClass: "text-white",
          subClass: "text-white/90",
        },
      ],
    },
  ];

  return (
    <Card className="flex flex-col justify-between">
      <CardHeader>
        <div className="flex items-start sm:items-center justify-between gap-2">
          <div>
            <CardTitle className="flex items-center gap-2">
              <Grid3X3 className="w-4 h-4 sm:w-5 sm:h-5 text-[#195742] shrink-0" />
              <span>C. Confusion Matrix Heatmap</span>
            </CardTitle>
            <CardDescription>
              Classification performance breakdown across {cmTotal.toLocaleString()} holdout test URLs
            </CardDescription>
          </div>
          <Badge variant="legitimate" className="shrink-0 text-[11px]">Holdout Test</Badge>
        </div>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="bg-[#F5F5F5] p-3.5 sm:p-4 rounded-xl border border-[#E8ECEB]">
          <div className="grid grid-cols-12 gap-2 text-center mb-2 pb-2 border-b border-[#E8ECEB] items-center">
            <div className="col-span-4 text-left text-[11px] sm:text-xs font-mono font-medium text-[#73787C]">Actual \ Predicted</div>
            <div className="col-span-4">
              <span className="text-[12px] sm:text-[13px] font-semibold text-[#202522] block leading-tight">Predicted Phishing</span>
              <span className="text-[11px] text-[#73787C] font-mono">(Class 0)</span>
            </div>
            <div className="col-span-4">
              <span className="text-[12px] sm:text-[13px] font-semibold text-[#202522] block leading-tight">Predicted Legitimate</span>
              <span className="text-[11px] text-[#73787C] font-mono">(Class 1)</span>
            </div>
          </div>

          {confusionCells.map((row) => (
            <div key={row.label} className="grid grid-cols-12 gap-2 items-stretch mb-2 last:mb-0">
              <div className="col-span-4 flex flex-col justify-center pr-1">
                <span className="text-[12px] sm:text-[13px] font-bold text-[#202522] leading-tight">{row.label}</span>
                <span className="text-[11px] text-[#73787C] font-mono">{row.sub}</span>
              </div>
              {row.items.map((cell) => (
                <div
                  key={cell.code}
                  className={`col-span-4 p-3.5 rounded-lg flex flex-col justify-between shadow-xs transition-colors ${cell.boxClass} ${
                    cell.isError ? "hover:brightness-95" : "hover:brightness-105"
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className={`text-[11px] uppercase font-mono font-bold tracking-wider ${cell.isError ? "text-[#D9534F]" : "opacity-90"}`}>
                      {cell.code}
                    </span>
                    <span className={`text-[10px] px-1.5 py-0.5 rounded-sm font-mono ${cell.tagClass}`}>
                      {cell.tag}
                    </span>
                  </div>
                  <div className={`text-xl sm:text-2xl font-mono font-bold my-1 tracking-tight ${cell.valClass}`}>
                    {cell.val.toLocaleString()}
                  </div>
                  <div className={`text-[11px] font-medium leading-tight ${cell.subClass}`}>
                    {cell.sub}
                  </div>
                </div>
              ))}
            </div>
          ))}
        </div>

        <div className="p-3 bg-[#F0FDFA] border border-[#CCFBF1] rounded-lg text-[13px] text-[#202522] leading-relaxed">
          <span className="font-semibold text-[#195742]">Matrix Summary: </span>
          Exactly <strong className="font-mono text-[#195742]">{totalCorrect.toLocaleString()}</strong> out of{" "}
          <strong className="font-mono">{cmTotal.toLocaleString()}</strong> test URLs were correctly classified (
          {accuracyPct}% accuracy), with only <strong className="font-mono text-[#D9534F]">{phishMissed.toLocaleString()}</strong> missed
          threats and <strong className="font-mono text-[#73787C]">{legitAlarm.toLocaleString()}</strong> false alarms.
        </div>
      </CardContent>
    </Card>
  );
}
