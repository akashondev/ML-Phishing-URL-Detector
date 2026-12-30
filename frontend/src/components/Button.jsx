import { cn } from "../utils";

const sizeStyles = {
  sm: "px-3 py-1.5 text-xs",
  md: "px-4 py-2 text-sm",
  lg: "px-6 py-2.5 text-base",
};

const variantStyles = {
  primary: "bg-[#195742] text-white hover:bg-[#134534] active:bg-[#0e3326] shadow-xs",
  secondary: "bg-[#F5F5F5] text-[#000000] border border-[#E8ECEB] hover:bg-[#E8ECEB]",
  outline: "bg-white text-[#000000] border border-[#E8ECEB] hover:bg-[#F5F5F5]",
  ghost: "bg-transparent text-[#73787C] hover:text-[#000000] hover:bg-[#F5F5F5]",
  mint: "bg-[#F0FDFA] text-[#195742] border border-[#CCFBF1] hover:bg-[#E0F7F2]",
};

export function Button({
  children,
  className,
  variant = "primary",
  size = "md",
  disabled = false,
  loading = false,
  type = "button",
  onClick,
  ...props
}) {
  return (
    <button
      type={type}
      disabled={disabled || loading}
      onClick={onClick}
      className={cn(
        "inline-flex items-center justify-center font-medium rounded-lg transition-colors duration-150 focus:outline-none focus:ring-2 focus:ring-[#195742]/40 disabled:opacity-50 disabled:pointer-events-none cursor-pointer",
        sizeStyles[size],
        variantStyles[variant],
        className
      )}
      {...props}
    >
      {loading && (
        <svg
          className="animate-spin -ml-1 mr-2 h-4 w-4 text-current"
          xmlns="http://www.w3.org/2000/svg"
          fill="none"
          viewBox="0 0 24 24"
        >
          <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
          <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8v4a4 4 0 00-4 4H4z" />
        </svg>
      )}
      {children}
    </button>
  );
}
