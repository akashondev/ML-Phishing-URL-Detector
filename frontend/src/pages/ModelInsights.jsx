import { useState, useEffect, useMemo } from "react";
import { Database, Layers, CheckCircle2, Cpu, AlertCircle, RefreshCw } from "lucide-react";
import { fetchModelInsights } from "../api";
import { Card } from "../components/Card";
import { Button } from "../components/Button";
import { PALETTE } from "../config";
import { DatasetDistributionChart } from "../components/pages/DatasetDistributionChart";
import { MetricsComparisonChart } from "../components/pages/MetricsComparisonChart";
import { ConfusionMatrixCard } from "../components/pages/ConfusionMatrixCard";
import { FeatureImportanceChart } from "../components/pages/FeatureImportanceChart";

const C = {
  forest: PALETTE.forest,
  mutedFeature: PALETTE.mutedFeature || "#8FA89B",
  red: PALETTE.phishingRed || "#D9534F",
};

const toPct = (val) => {
  if (val == null) return null;
  const num = typeof val === "number" ? val : parseFloat(val);
  return isNaN(num) ? null : num <= 1 && num > 0 ? num * 100 : num;
};

export function ModelInsights() {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [featureView, setFeatureView] = useState("top10");

  const loadData = () => {
    setLoading(true);
    setError(null);
    fetchModelInsights()
      .then((res) => {
        setData(res);
        setLoading(false);
      })
      .catch((err) => {
        setError(err.message || "Failed to load model insights");
        setLoading(false);
      });
  };

  useEffect(() => {
    loadData();
  }, []);

  const formatModelName = (name) => {
    if (!name) return "";
    return name === "RandomForestClassifier" ? "Random Forest Classifier" : name.replace(/([a-z])([A-Z])/g, "$1 $2");
  };

  const dataset = data?.dataset || {};
  const split = data?.split || {};
  const test = data?.test || {};
  const train = data?.train || {};
  const cm = data?.confusion_matrix || {};
  const rawFeatures = data?.feature_importance || data?.feature_importances || [];
  const nFeatures = data?.n_features || rawFeatures.length || 32;
  const modelName = data?.model_name || "RandomForestClassifier";

  const totalDatasetSize = dataset.total ?? data?.total_dataset_size ?? 235795;
  const legitDatasetSize = dataset.legitimate ?? data?.dataset_distribution?.legitimate ?? 134850;
  const phishDatasetSize = dataset.phishing ?? data?.dataset_distribution?.phishing ?? 100945;

  const trainSize = split.train ?? data?.train_size ?? 188636;
  const testSize = split.test ?? data?.test_size ?? 47159;

  const datasetChartData = useMemo(() => {
    const total = totalDatasetSize || 1;
    return [
      { category: "Legitimate URLs", count: legitDatasetSize, percentage: `${((legitDatasetSize / total) * 100).toFixed(2)}%`, color: C.forest },
      { category: "Phishing URLs", count: phishDatasetSize, percentage: `${((phishDatasetSize / total) * 100).toFixed(2)}%`, color: C.red },
    ];
  }, [totalDatasetSize, legitDatasetSize, phishDatasetSize]);

  const metricsChartData = useMemo(() => {
    if (!data) return [];
    const testMetrics = data.testing_metrics || {};
    const trainMetrics = data.training_metrics || {};

    const items = [
      { metric: "ROC-AUC", Testing: toPct(test.roc_auc ?? testMetrics.roc_auc), Training: toPct(train.roc_auc ?? trainMetrics.roc_auc) },
      { metric: "Accuracy", Testing: toPct(test.accuracy ?? testMetrics.accuracy), Training: toPct(train.accuracy ?? trainMetrics.accuracy) },
      { metric: "Recall", Testing: toPct(test.recall ?? testMetrics.recall), Training: toPct(train.recall ?? trainMetrics.recall) },
      { metric: "F1-Score", Testing: toPct(test.f1 ?? test.f1_score ?? testMetrics.f1_score ?? testMetrics.f1), Training: toPct(train.f1 ?? train.f1_score ?? trainMetrics.f1_score ?? trainMetrics.f1) },
      { metric: "Precision", Testing: toPct(test.precision ?? testMetrics.precision), Training: toPct(train.precision ?? trainMetrics.precision) },
    ];

    return items.map((item) => ({
      metric: item.metric,
      Testing: item.Testing != null ? +item.Testing.toFixed(2) : undefined,
      Training: item.Training != null ? +item.Training.toFixed(2) : undefined,
    }));
  }, [data, test, train]);

  const normalizedFeatures = useMemo(() => {
    return rawFeatures.map((item) => {
      const name = item.feature || item.name;
      const pct = toPct(item.importance) ?? 0;
      return {
        name,
        percentage: +pct.toFixed(pct < 0.01 ? 4 : 2),
        displayPct: pct < 0.01 ? `${pct.toFixed(4)}%` : `${pct.toFixed(2)}%`,
      };
    }).sort((a, b) => b.percentage - a.percentage);
  }, [rawFeatures]);

  const topFeature = normalizedFeatures[0] || { name: "IsHTTPS", percentage: 38.17, displayPct: "38.17%" };
  const top3Sum = normalizedFeatures.slice(0, 3).reduce((acc, f) => acc + f.percentage, 0);

  const displayedFeatures = useMemo(() => {
    const list = featureView === "top10" ? normalizedFeatures.slice(0, 10) : normalizedFeatures;
    return [...list].reverse().map((item) => ({
      ...item,
      isTop: item.name === topFeature.name,
      color: item.name === topFeature.name ? C.forest : C.mutedFeature,
    }));
  }, [normalizedFeatures, featureView, topFeature]);

  // Confusion matrix calculations (0=phishing, 1=legitimate)
  const phishCaught = cm.true_phishing ?? cm.tn ?? 19172;
  const phishMissed = cm.false_legitimate ?? cm.fp ?? 1017;
  const legitAlarm = cm.false_phishing ?? cm.fn ?? 35;
  const legitPassed = cm.true_legitimate ?? cm.tp ?? 26935;

  const phishTotal = phishCaught + phishMissed;
  const legitTotal = legitAlarm + legitPassed;
  const cmTotal = phishTotal + legitTotal;
  const totalCorrect = phishCaught + legitPassed;
  const accuracyPct = cmTotal > 0 ? ((totalCorrect / cmTotal) * 100).toFixed(2) : "0.00";

  const topCards = [
    { title: "Model Type", icon: Cpu, value: formatModelName(modelName), rawValue: modelName, sub: "150 Decision Trees", isName: true },
    { title: "Dataset Size", icon: Database, value: totalDatasetSize.toLocaleString(), sub: "PhiUSIIL Benchmark" },
    { title: "Input Features", icon: Layers, value: `${nFeatures} Features`, sub: "Lexical & Structural" },
    { title: "Test Accuracy", icon: CheckCircle2, value: `${toPct(test.accuracy)?.toFixed(2) ?? "0.00"}%`, sub: `ROC-AUC: ${toPct(test.roc_auc)?.toFixed(2) ?? "0.00"}%`, highlight: true },
  ];

  return (
    <div className="space-y-6 sm:space-y-8 animate-fade-in text-[#202522]">
      {/* Page Header */}
      <div className="space-y-2 border-b border-[#E8ECEB] pb-5 sm:pb-6">
        <div className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-[#F0FDFA] border border-[#CCFBF1] text-[#195742] text-xs font-semibold tracking-wide">
          Verified Machine Learning Architecture
        </div>
        <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-[#202522]">
          Model Insights & Benchmark Evaluation
        </h1>
        <p className="text-[13px] sm:text-sm text-[#73787C] max-w-2xl leading-relaxed">
          Comprehensive evaluation metrics, class balance, confusion matrix breakdown, and
          feature importance rankings from the trained Random Forest classifier evaluated on the
          PhiUSIIL 235k+ URL dataset.
        </p>
      </div>

      {/* Loading State */}
      {loading && (
        <Card className="p-12 text-center flex flex-col items-center justify-center space-y-3">
          <div className="w-8 h-8 rounded-full border-2 border-[#195742] border-t-transparent animate-spin" />
          <div className="text-sm font-semibold text-[#202522]">Loading model insights...</div>
          <div className="text-xs text-[#73787C]">Retrieving benchmark evaluation and live feature importances</div>
        </Card>
      )}

      {/* Error State */}
      {!loading && error && (
        <Card className="p-8 text-center flex flex-col items-center justify-center space-y-4">
          <div className="w-10 h-10 rounded-full bg-red-50 border border-red-100 flex items-center justify-center text-[#D9534F]">
            <AlertCircle className="w-5 h-5" />
          </div>
          <div className="space-y-1">
            <div className="text-sm font-bold text-[#202522]">Failed to load model insights</div>
            <div className="text-xs text-[#73787C] max-w-md">{error}</div>
          </div>
          <Button onClick={loadData} variant="primary" size="sm">
            <RefreshCw className="w-3.5 h-3.5 mr-1.5" />
            Retry
          </Button>
        </Card>
      )}

      {/* Main Content */}
      {!loading && !error && data && (
        <>
          {/* Top 4 Overview Metric Cards */}
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            {topCards.map((c) => {
              const Icon = c.icon;
              return (
                <Card key={c.title} className="p-4 sm:p-5 flex flex-col justify-between">
                  <div className="flex items-center justify-between text-[#73787C] mb-2">
                    <span className="text-[11px] sm:text-xs font-mono uppercase tracking-wider font-medium">{c.title}</span>
                    <Icon className="w-4 h-4 text-[#195742] shrink-0" />
                  </div>
                  <div className="min-w-0">
                    <div
                      className={c.isName
                        ? "text-[15px] sm:text-base lg:text-[17px] font-bold text-[#202522] leading-snug break-words"
                        : `text-xl sm:text-2xl font-bold font-mono tracking-tight ${c.highlight ? "text-[#195742]" : "text-[#202522]"}`
                      }
                      title={c.rawValue || c.value}
                    >
                      {c.value}
                    </div>
                    <div className="text-[12px] text-[#73787C] mt-1 font-medium truncate">{c.sub}</div>
                  </div>
                </Card>
              );
            })}
          </div>

          {/* Charts Grid: 2 Columns on Desktop */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <DatasetDistributionChart
              datasetChartData={datasetChartData}
              totalDatasetSize={totalDatasetSize}
              legitDatasetSize={legitDatasetSize}
              phishDatasetSize={phishDatasetSize}
            />

            <MetricsComparisonChart
              metricsChartData={metricsChartData}
              trainSize={trainSize}
              testSize={testSize}
              test={test}
            />

            <ConfusionMatrixCard
              phishCaught={phishCaught}
              phishMissed={phishMissed}
              legitAlarm={legitAlarm}
              legitPassed={legitPassed}
              cmTotal={cmTotal}
              totalCorrect={totalCorrect}
              accuracyPct={accuracyPct}
            />

            <FeatureImportanceChart
              displayedFeatures={displayedFeatures}
              normalizedFeatures={normalizedFeatures}
              topFeature={topFeature}
              top3Sum={top3Sum}
              nFeatures={nFeatures}
              featureView={featureView}
              setFeatureView={setFeatureView}
            />
          </div>
        </>
      )}
    </div>
  );
}
