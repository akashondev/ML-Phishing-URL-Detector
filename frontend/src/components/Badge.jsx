import { cn } from "../utils";

const variantStyles = {
  legitimate: "bg-[#F0FDFA] text-[#195742] border border-[#CCFBF1]",
  phishing: "bg-[#000000] text-white border border-[#000000]",
  forest: "bg-[#195742] text-white",
  neutral: "bg-[#F5F5F5] text-[#73787C] border border-[#E8ECEB]",
  outline: "bg-white text-[#000000] border border-[#E8ECEB]",
};

export function Badge({ children, variant = "neutral", className }) {
  return (
    <span
      className={cn(
        "inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium tracking-wide transition-colors",
        variantStyles[variant],
        className
      )}
    >
      {children}
    </span>
  );
}
