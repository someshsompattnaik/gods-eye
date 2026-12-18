"use client";

import type { ReactNode } from "react";
import { AnimatePresence, motion } from "motion/react";
import { X } from "lucide-react";

export function Drawer({
  open,
  onClose,
  title,
  subtitle,
  headerActions,
  maxWidthClass = "sm:max-w-2xl",
  children,
}: {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  subtitle?: ReactNode;
  headerActions?: ReactNode;
  maxWidthClass?: string;
  children: ReactNode;
}) {
  return (
    <AnimatePresence>
      {open && (
        <motion.div
          key="hud-drawer-backdrop"
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          transition={{ duration: 0.18 }}
          className="fixed inset-0 z-50 flex items-end sm:items-stretch sm:justify-end bg-black/80 backdrop-blur-sm"
          onClick={onClose}
        >
          <motion.div
            key="hud-drawer-panel"
            initial={{ y: 24, opacity: 0.85 }}
            animate={{ y: 0, opacity: 1 }}
            exit={{ y: 24, opacity: 0 }}
            transition={{ type: "spring", stiffness: 320, damping: 32 }}
            onClick={(e) => e.stopPropagation()}
            className={`relative w-full ${maxWidthClass} bg-[#020611]/95 backdrop-blur-xl border-t sm:border-t-0 sm:border-l border-sky-400/35 rounded-t-2xl sm:rounded-none max-h-[92dvh] sm:max-h-full sm:h-full overflow-y-auto p-4 sm:p-6 pb-8 space-y-4 sm:space-y-5 shadow-[0_0_40px_rgba(30,144,255,0.2)]`}
          >
            {/* HUD Corner Brackets */}
            <span
              aria-hidden
              className="pointer-events-none hidden sm:block absolute top-2 left-2 h-3 w-3 border-t-2 border-l-2 border-cyan-400/80"
            />
            <span
              aria-hidden
              className="pointer-events-none hidden sm:block absolute bottom-2 left-2 h-3 w-3 border-b-2 border-l-2 border-cyan-400/80"
            />

            <div className="sm:hidden mx-auto h-1.5 w-12 rounded-full bg-sky-400/35" />

            <div className="flex flex-wrap items-start justify-between gap-3 border-b border-sky-400/20 pb-4">
              <div className="min-w-0 flex-1 space-y-1">
                <div className="text-base sm:text-lg font-bold text-[#E6F1FF]">{title}</div>
                {subtitle && <div className="text-xs text-[#8FA9CC]">{subtitle}</div>}
              </div>
              <div className="flex items-center gap-2 shrink-0">
                {headerActions}
                <button
                  type="button"
                  onClick={onClose}
                  aria-label="Close panel"
                  className="rounded-lg border border-sky-400/30 bg-[rgba(8,20,45,0.65)] p-1.5 text-[#8FA9CC] hover:border-cyan-400 hover:text-white transition-colors"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>
            </div>

            {children}
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}
