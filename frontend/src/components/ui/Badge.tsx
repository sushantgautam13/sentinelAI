import type { ReactNode } from "react";

type BadgeTone = "green" | "amber" | "red" | "blue" | "neutral";

const TONE_CLASSES: Record<BadgeTone, string> = {
  green: "border-emerald-500/30 bg-emerald-500/10 text-emerald-400",
  amber: "border-amber-500/30 bg-amber-500/10 text-amber-400",
  red: "border-rose-500/30 bg-rose-500/10 text-rose-400",
  blue: "border-sky-500/30 bg-sky-500/10 text-sky-400",
  neutral: "border-slate-700 bg-slate-800/70 text-slate-300",
};

interface BadgeProps {
  tone?: BadgeTone;
  children: ReactNode;
}

export function Badge({ tone = "neutral", children }: BadgeProps) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-0.5 text-xs font-medium ${TONE_CLASSES[tone]}`}
    >
      {children}
    </span>
  );
}
