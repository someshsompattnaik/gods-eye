"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { Briefcase, Check, ChevronDown, Plus, Search, X } from "lucide-react";
import { GLOBAL_JOB_ROLES, isReservedPrivilegeJobTitle } from "@/lib/constants/job-roles";
import { cn } from "@/lib/utils";

export function JobRoleCombobox({
  value,
  onChange,
  required = false,
  placeholder = "Select or search your job role worldwide...",
}: {
  value: string;
  onChange: (val: string) => void;
  required?: boolean;
  placeholder?: string;
}) {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const containerRef = useRef<HTMLDivElement | null>(null);
  const searchInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    const onDocClick = (e: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const onEsc = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    document.addEventListener("mousedown", onDocClick);
    document.addEventListener("keydown", onEsc);
    return () => {
      document.removeEventListener("mousedown", onDocClick);
      document.removeEventListener("keydown", onEsc);
    };
  }, []);

  useEffect(() => {
    if (open) {
      const id = setTimeout(() => searchInputRef.current?.focus(), 20);
      return () => clearTimeout(id);
    }
  }, [open]);

  const filteredGroups = useMemo(() => {
    const needle = query.trim().toLowerCase();
    if (!needle) return GLOBAL_JOB_ROLES;
    return GLOBAL_JOB_ROLES.map((group) => {
      const catMatch = group.category.toLowerCase().includes(needle);
      const roles = catMatch
        ? group.roles
        : group.roles.filter((r) => r.toLowerCase().includes(needle));
      return { ...group, roles };
    }).filter((group) => group.roles.length > 0);
  }, [query]);

  const trimmedQuery = query.trim();
  const hasExactMatch = useMemo(() => {
    if (!trimmedQuery) return true;
    const lower = trimmedQuery.toLowerCase();
    return GLOBAL_JOB_ROLES.some((g) => g.roles.some((r) => r.toLowerCase() === lower));
  }, [trimmedQuery]);

  function selectRole(role: string) {
    onChange(role);
    setOpen(false);
    setQuery("");
  }

  return (
    <div ref={containerRef} className="relative">
      {/* Hidden input keeps native HTML form required validation working cleanly */}
      {required && (
        <input
          tabIndex={-1}
          aria-hidden="true"
          required
          value={value}
          onChange={() => {}}
          className="sr-only"
        />
      )}

      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        aria-expanded={open}
        className={cn(
          "w-full flex items-center justify-between gap-2 rounded border bg-[#020611]/90 px-3.5 py-2.5 text-left font-mono text-sm transition",
          open
            ? "border-[#22D3EE] shadow-[0_2px_14px_rgba(34,211,238,0.28)]"
            : "border-sky-400/25 hover:border-sky-400/50"
        )}
      >
        <span className="flex items-center gap-2 min-w-0">
          <Briefcase className="h-4 w-4 text-[#22D3EE] shrink-0" />
          <span className={cn("truncate", value ? "text-[#E6F1FF]" : "text-[#8FA9CC]/70")}>
            {value || placeholder}
          </span>
        </span>
        <span className="flex items-center gap-1 shrink-0">
          {value && (
            <span
              role="button"
              tabIndex={0}
              aria-label="Clear role"
              onClick={(e) => {
                e.stopPropagation();
                onChange("");
              }}
              onKeyDown={(e) => {
                if (e.key === "Enter" || e.key === " ") {
                  e.preventDefault();
                  e.stopPropagation();
                  onChange("");
                }
              }}
              className="rounded p-0.5 text-[#8FA9CC] hover:text-white"
            >
              <X className="h-3.5 w-3.5" />
            </span>
          )}
          <ChevronDown
            className={cn(
              "h-4 w-4 text-[#8FA9CC] transition-transform",
              open && "rotate-180 text-[#22D3EE]"
            )}
          />
        </span>
      </button>

      {open && (
        <div className="absolute left-0 right-0 z-50 mt-1.5 rounded border border-cyan-400/45 bg-[#050b18]/98 shadow-[0_12px_40px_rgba(0,0,0,0.85),0_0_24px_rgba(30,144,255,0.25)] backdrop-blur-xl overflow-hidden">
          <div className="border-b border-sky-400/20 p-2">
            <div className="relative">
              <Search className="absolute left-2.5 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-[#22D3EE]" />
              <input
                ref={searchInputRef}
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search role (e.g. SOC Analyst, Pentester, IT, CISO...)"
                className="w-full rounded border border-sky-400/25 bg-[#020611] pl-8 pr-3 py-1.5 font-mono text-xs text-white placeholder-[#8FA9CC]/70 focus:border-[#22D3EE] focus:outline-none"
              />
            </div>
          </div>

          <div className="max-h-60 overflow-y-auto p-1.5 space-y-2">
            {trimmedQuery && !hasExactMatch && !isReservedPrivilegeJobTitle(trimmedQuery) && (
              <button
                type="button"
                onClick={() => selectRole(trimmedQuery)}
                className="w-full flex items-center gap-2 rounded border border-cyan-400/35 bg-sky-500/15 px-3 py-2 text-left text-xs font-mono text-[#7DD3FC] hover:bg-sky-500/25"
              >
                <Plus className="h-3.5 w-3.5 shrink-0" />
                <span>
                  Use custom role: <strong className="text-white">&ldquo;{trimmedQuery}&rdquo;</strong>
                </span>
              </button>
            )}

            {trimmedQuery && isReservedPrivilegeJobTitle(trimmedQuery) && (
              <div className="rounded border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-[11px] font-mono text-rose-300">
                &ldquo;Admin&rdquo; is a restricted system privilege, not a job role. Please choose your professional title.
              </div>
            )}

            {filteredGroups.length === 0 ? (
              <div className="px-3 py-4 text-center text-xs text-[#8FA9CC]">
                No preset role matched. Click above to add your custom role.
              </div>
            ) : (
              filteredGroups.map((group) => (
                <div key={group.category} className="space-y-0.5">
                  <div className="px-2.5 py-1 font-hud text-[10px] font-bold uppercase tracking-wider text-[#22D3EE]/90 bg-[#020611]/70 rounded">
                    {group.category}
                  </div>
                  {group.roles.map((role) => {
                    const selected = value === role;
                    return (
                      <button
                        key={`${group.category}:${role}`}
                        type="button"
                        onClick={() => selectRole(role)}
                        className={cn(
                          "w-full flex items-center justify-between gap-2 rounded px-3 py-1.5 text-left text-xs transition",
                          selected
                            ? "bg-sky-500/25 text-white font-semibold"
                            : "text-slate-200 hover:bg-sky-500/15 hover:text-white"
                        )}
                      >
                        <span className="truncate">{role}</span>
                        {selected && <Check className="h-3.5 w-3.5 text-[#3DDC97] shrink-0" />}
                      </button>
                    );
                  })}
                </div>
              ))
            )}
          </div>
        </div>
      )}
    </div>
  );
}
