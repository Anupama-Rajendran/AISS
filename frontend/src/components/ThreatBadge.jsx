import clsx from "clsx";
import { ShieldCheck, ShieldAlert, AlertTriangle, Info, Shield } from "lucide-react";

const CONFIG = {
  SAFE:     { label: "Safe",     color: "text-green-400",  bg: "bg-green-400/10",  border: "border-green-400/30",  icon: ShieldCheck },
  LOW:      { label: "Low",      color: "text-lime-400",   bg: "bg-lime-400/10",   border: "border-lime-400/30",   icon: Info },
  MEDIUM:   { label: "Medium",   color: "text-amber-400",  bg: "bg-amber-400/10",  border: "border-amber-400/30",  icon: AlertTriangle },
  HIGH:     { label: "High",     color: "text-red-400",    bg: "bg-red-400/10",    border: "border-red-400/30",    icon: ShieldAlert },
  CRITICAL: { label: "Critical", color: "text-purple-400", bg: "bg-purple-400/10", border: "border-purple-400/30", icon: ShieldAlert },
};

export default function ThreatBadge({ level, size = "md" }) {
  const cfg = CONFIG[level] || CONFIG.SAFE;
  const Icon = cfg.icon;
  const iconSize = size === "sm" ? 14 : size === "lg" ? 22 : 16;
  const textSize = size === "sm" ? "text-xs" : size === "lg" ? "text-base" : "text-sm";

  return (
    <span
      className={clsx(
        "inline-flex items-center gap-1.5 font-semibold uppercase tracking-wider px-2.5 py-1 rounded-full border",
        cfg.color, cfg.bg, cfg.border, textSize
      )}
    >
      <Icon size={iconSize} />
      {cfg.label}
    </span>
  );
}

export { CONFIG as THREAT_CONFIG };
