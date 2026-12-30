import { useState } from "react";
import { NavLink } from "react-router-dom";
import { ShieldCheck, Menu, X } from "lucide-react";
import { APP_NAME } from "../config";

const navLinks = [
  { name: "Home", path: "/" },
  { name: "Model Insights", path: "/model-insights" },
];

const linkClass = ({ isActive }) =>
  `px-4 py-2 rounded-lg text-sm sm:text-[15px] font-medium transition-colors ${
    isActive
      ? "text-[#195742] bg-[#F0FDFA] font-semibold border border-[#CCFBF1]"
      : "text-[#73787C] hover:text-[#000000] hover:bg-[#F5F5F5]"
  }`;

export function Navbar() {
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  return (
    <header className="sticky top-0 z-50 bg-white/95 backdrop-blur-xs border-b border-[#E8ECEB]">
      <div className="max-w-6xl mx-auto px-4 sm:px-6 lg:px-8">
        <div className="flex items-center justify-between h-16 sm:h-18">
          <NavLink to="/" className="flex items-center gap-3 text-[#000000] hover:opacity-90 transition-opacity">
            <div className="w-9 h-9 rounded-lg bg-[#195742] flex items-center justify-center text-white shadow-xs">
              <ShieldCheck className="w-5 h-5" />
            </div>
            <div className="flex flex-col">
              <span className="text-base sm:text-lg font-bold tracking-tight text-[#000000]">{APP_NAME}</span>
              <span className="text-xs text-[#73787C] tracking-wider uppercase font-mono">ML Security</span>
            </div>
          </NavLink>

          <nav className="hidden md:flex items-center gap-2">
            {navLinks.map((link) => (
              <NavLink key={link.path} to={link.path} className={linkClass}>
                {link.name}
              </NavLink>
            ))}
          </nav>

          <div className="flex md:hidden">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(!mobileMenuOpen)}
              className="p-2 rounded-lg text-[#73787C] hover:text-[#000000] hover:bg-[#F5F5F5] focus:outline-none"
              aria-label="Toggle Navigation Menu"
            >
              {mobileMenuOpen ? <X className="w-6 h-6" /> : <Menu className="w-6 h-6" />}
            </button>
          </div>
        </div>
      </div>

      {mobileMenuOpen && (
        <div className="md:hidden border-t border-[#E8ECEB] bg-white px-4 pt-3 pb-5 space-y-2">
          {navLinks.map((link) => (
            <NavLink
              key={link.path}
              to={link.path}
              onClick={() => setMobileMenuOpen(false)}
              className={({ isActive }) => `block py-2.5 ${linkClass({ isActive })}`}
            >
              {link.name}
            </NavLink>
          ))}
        </div>
      )}
    </header>
  );
}
