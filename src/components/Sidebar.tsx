import React from 'react';
import {
  FolderSearch,
  ShieldCheck,
  Sparkles,
  Globe,
  Wifi,
  SlidersHorizontal,
  Lock,
  Zap,
  FileCode2,
  Terminal,
  FileSpreadsheet,
  Settings,
  PanelLeftClose,
  PanelLeftOpen,
  Shield,
  X,
} from 'lucide-react';
import type { NavTab } from './Header.tsx';

interface SidebarProps {
  activeTab: NavTab;
  onTabChange: (tab: NavTab) => void;
  collapsed: boolean;
  onToggleCollapse: () => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
  quarantineCount: number;
  threatsCount: number;
  newIntrudersCount?: number;
  aiAutoKill: boolean;
  ecoMode: boolean;
}

interface NavGroup {
  label: string;
  items: {
    id: NavTab;
    label: string;
    icon: React.ReactNode;
    badge?: string | number;
    badgeTone?: 'red' | 'emerald' | 'amber' | 'teal' | 'cyan';
  }[];
}

export const Sidebar: React.FC<SidebarProps> = ({
  activeTab,
  onTabChange,
  collapsed,
  onToggleCollapse,
  mobileOpen,
  onCloseMobile,
  quarantineCount,
  threatsCount,
  newIntrudersCount,
  aiAutoKill,
  ecoMode,
}) => {
  const groups: NavGroup[] = [
    {
      label: 'Defense',
      items: [
        {
          id: 'scanner',
          label: 'Scanner Core',
          icon: <FolderSearch className="w-4 h-4 shrink-0" />,
          badge: threatsCount > 0 ? threatsCount : undefined,
          badgeTone: 'red',
        },
        {
          id: 'shields',
          label: 'Core Shields',
          icon: <ShieldCheck className="w-4 h-4 shrink-0" />,
          badge: ecoMode ? 'ECO' : undefined,
          badgeTone: 'teal',
        },
        {
          id: 'ai-hunter',
          label: 'AI Hunter',
          icon: <Sparkles className="w-4 h-4 shrink-0 text-cyan-400" />,
          badge: aiAutoKill ? 'AUTO' : undefined,
          badgeTone: 'emerald',
        },
      ],
    },
    {
      label: 'Protection',
      items: [
        {
          id: 'web-protection',
          label: 'Web & DNS Shield',
          icon: <Globe className="w-4 h-4 shrink-0" />,
        },
        {
          id: 'network',
          label: 'Network Guard',
          icon: <Wifi className="w-4 h-4 shrink-0" />,
          badge: newIntrudersCount && newIntrudersCount > 0 ? newIntrudersCount : undefined,
          badgeTone: 'amber',
        },
        {
          id: 'vulnerability',
          label: 'System Advisor',
          icon: <SlidersHorizontal className="w-4 h-4 shrink-0" />,
        },
      ],
    },
    {
      label: 'Vault & Speed',
      items: [
        {
          id: 'quarantine',
          label: 'Quarantine Vault',
          icon: <Lock className="w-4 h-4 shrink-0" />,
          badge: quarantineCount > 0 ? quarantineCount : undefined,
          badgeTone: 'amber',
        },
        {
          id: 'optimizer',
          label: 'Speedup & RAM',
          icon: <Zap className="w-4 h-4 shrink-0 text-amber-400" />,
        },
      ],
    },
    {
      label: 'Audit & Config',
      items: [
        { id: 'eicar', label: 'EICAR Test Lab', icon: <FileCode2 className="w-4 h-4 shrink-0" /> },
        { id: 'windows-audit', label: 'Win Persistence', icon: <Terminal className="w-4 h-4 shrink-0" /> },
        { id: 'report', label: 'Threat Reports', icon: <FileSpreadsheet className="w-4 h-4 shrink-0" /> },
        { id: 'settings', label: 'Settings', icon: <Settings className="w-4 h-4 shrink-0" /> },
      ],
    },
  ];

  const badgeStyle = (tone?: string) => {
    switch (tone) {
      case 'red':
        return 'bg-red-500/20 text-red-300 border-red-500/40';
      case 'teal':
        return 'bg-teal-500/15 text-teal-300 border-teal-500/35';
      case 'emerald':
        return 'bg-emerald-500/15 text-emerald-300 border-emerald-500/35';
      case 'amber':
        return 'bg-amber-500/20 text-amber-300 border-amber-500/40';
      default:
        return 'bg-cyan-500/15 text-cyan-300 border-cyan-500/35';
    }
  };

  const handleSelect = (id: NavTab) => {
    onTabChange(id);
    onCloseMobile();
  };

  const railContent = (
    <div className="flex flex-col h-full bg-[#080c15] border-r border-slate-800/80 select-none">
      {/* Top Brand Header */}
      <div className="h-14 px-3 flex items-center justify-between border-b border-slate-800/80 shrink-0">
        <div className={`flex items-center gap-2.5 min-w-0 ${collapsed ? 'mx-auto' : ''}`}>
          <div className="w-8 h-8 rounded-xl icon-cube-3d bg-gradient-to-br from-blue-600/30 to-cyan-500/20 border border-blue-400/40 flex items-center justify-center overflow-hidden shrink-0">
            <img
              src="/icon.png"
              alt="AegisShield"
              className="w-full h-full object-cover"
              onError={(e) => {
                (e.target as HTMLElement).style.display = 'none';
              }}
            />
          </div>
          {!collapsed && (
            <div className="min-w-0">
              <div className="text-xs font-extrabold tracking-tight text-slate-100 truncate">
                AegisShield
              </div>
              <div className="text-[10px] font-mono text-emerald-400/90 flex items-center gap-1">
                <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 shrink-0" />
                <span className="truncate">Obsidian v2.6</span>
              </div>
            </div>
          )}
        </div>

        {/* Desktop Collapse Toggle */}
        {!collapsed && (
          <button
            onClick={onToggleCollapse}
            className="hidden lg:flex p-1.5 rounded-lg text-slate-400 hover:text-slate-100 hover:bg-slate-800/70 transition-colors"
            title="Collapse Sidebar"
          >
            <PanelLeftClose className="w-4 h-4" />
          </button>
        )}

        {/* Mobile Close Button */}
        <button
          onClick={onCloseMobile}
          className="lg:hidden p-1.5 rounded-lg text-slate-400 hover:text-slate-100 hover:bg-slate-800/70"
          aria-label="Close navigation"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      {/* Expand button when collapsed */}
      {collapsed && (
        <div className="hidden lg:flex justify-center pt-2.5">
          <button
            onClick={onToggleCollapse}
            className="p-1.5 rounded-lg text-slate-400 hover:text-slate-100 hover:bg-slate-800/70 transition-colors"
            title="Expand Sidebar"
          >
            <PanelLeftOpen className="w-4 h-4" />
          </button>
        </div>
      )}

      {/* Navigation Sections */}
      <nav className="flex-1 overflow-y-auto py-3 px-2.5 space-y-4">
        {groups.map((group) => (
          <div key={group.label} className="space-y-1">
            {!collapsed && (
              <div className="px-2.5 pb-0.5 text-[10px] font-bold uppercase tracking-wider text-slate-500">
                {group.label}
              </div>
            )}
            {group.items.map((item) => {
              const isActive = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => handleSelect(item.id)}
                  title={collapsed ? item.label : undefined}
                  className={`w-full flex items-center ${
                    collapsed ? 'justify-center px-2' : 'justify-between px-2.5'
                  } py-2 rounded-xl text-xs font-medium transition-all ${
                    isActive
                      ? 'bg-gradient-to-r from-blue-600/25 via-blue-500/15 to-transparent text-blue-200 border border-blue-500/40 shadow-[inset_0_1px_0_rgba(255,255,255,0.1)] font-semibold'
                      : 'text-slate-400 hover:text-slate-100 hover:bg-slate-900/80 border border-transparent'
                  }`}
                >
                  <div className="flex items-center gap-2.5 min-w-0">
                    <span className={isActive ? 'text-blue-400' : 'text-slate-400'}>{item.icon}</span>
                    {!collapsed && <span className="truncate">{item.label}</span>}
                  </div>
                  {!collapsed && item.badge !== undefined && (
                    <span
                      className={`text-[10px] font-mono font-bold px-1.5 py-0.2 rounded border shrink-0 ${badgeStyle(
                        item.badgeTone
                      )}`}
                    >
                      {item.badge}
                    </span>
                  )}
                </button>
              );
            })}
          </div>
        ))}
      </nav>

      {/* Bottom Coexistence Status Card */}
      <div className="p-2.5 border-t border-slate-800/80 shrink-0">
        {collapsed ? (
          <button
            onClick={() => handleSelect('shields')}
            title="Defender Dual-Guard Active"
            className="w-full py-2 flex items-center justify-center rounded-xl bg-slate-900/70 border border-slate-800 text-emerald-400 hover:border-emerald-500/40"
          >
            <Shield className="w-4 h-4" />
          </button>
        ) : (
          <button
            onClick={() => handleSelect('shields')}
            className="w-full p-2.5 rounded-xl card-3d-interactive text-left flex items-center gap-2.5"
          >
            <div className="w-7 h-7 rounded-lg bg-emerald-500/15 border border-emerald-500/35 flex items-center justify-center text-emerald-400 shrink-0">
              <Shield className="w-3.5 h-3.5" />
            </div>
            <div className="min-w-0 flex-1">
              <div className="text-[11px] font-bold text-slate-200 truncate">Defender Sync</div>
              <div className="text-[10px] font-mono text-emerald-400 truncate">Dual-Guard Ready</div>
            </div>
          </button>
        )}
      </div>
    </div>
  );

  return (
    <>
      {/* Desktop Fixed Rail */}
      <aside
        className={`hidden lg:block shrink-0 transition-[width] duration-200 sticky top-0 h-screen z-30 ${
          collapsed ? 'w-[68px]' : 'w-[228px]'
        }`}
      >
        {railContent}
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="lg:hidden fixed inset-0 z-50 flex">
          <div className="fixed inset-0 bg-black/65" onClick={onCloseMobile} />
          <div className="relative w-64 max-w-[80vw] h-full z-10">{railContent}</div>
        </div>
      )}
    </>
  );
};
