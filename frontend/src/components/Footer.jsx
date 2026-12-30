import { APP_NAME } from "../config";

export function Footer() {
  return (
    <footer className="mt-auto border-t border-[#E8ECEB] bg-white py-6">
      <div className="max-w-6xl mx-auto px-4 sm:px-6 lg:px-8 flex flex-col sm:flex-row items-center justify-between gap-3 text-xs text-[#73787C]">
        <div className="flex items-center gap-2">
          <span className="font-medium text-[#000000]">{APP_NAME}</span>
          <span>•</span>
          <span>Random Forest Classification System</span>
        </div>
        <p className="text-[11px]">
          Trained on 235k+ PhiUSIIL URL benchmark dataset
        </p>
      </div>
    </footer>
  );
}
