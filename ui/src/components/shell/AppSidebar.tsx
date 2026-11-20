import { Link, useLocation } from "react-router-dom";
import {
  Command,
  Keyboard,
  PanelLeft,
} from "lucide-react";

import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarRail,
  SidebarSeparator,
  useSidebar,
} from "@/components/ui/sidebar";
import { Kbd, KbdGroup } from "@/components/ui/kbd";
import { NAV_ITEMS, findNavItem } from "@/lib/navigation";
import { useUiStore } from "@/stores/ui-store";

function BrandMark() {
  return (
    <span
      aria-hidden="true"
      className="flex size-8 shrink-0 items-center justify-center rounded-md border border-vdap/45 bg-vdap/10 text-vdap"
    >
      <svg viewBox="0 0 24 24" fill="none" className="size-4.5" stroke="currentColor" strokeWidth="1.6">
        <circle cx="5.5" cy="6" r="2.25" />
        <circle cx="18.5" cy="12" r="2.25" />
        <circle cx="5.5" cy="18" r="2.25" />
        <path d="M7.6 7.2 16.4 11M16.4 13 7.6 16.8" strokeLinecap="round" />
      </svg>
    </span>
  );
}

export function AppSidebar() {
  const location = useLocation();
  const active = findNavItem(location.pathname);
  const setCommandOpen = useUiStore((state) => state.setCommandOpen);
  const setShortcutsOpen = useUiStore((state) => state.setShortcutsOpen);
  const { state, isMobile, setOpenMobile, toggleSidebar } = useSidebar();

  const closeMobile = () => {
    if (isMobile) {
      setOpenMobile(false);
    }
  };

  return (
    <Sidebar collapsible="icon" data-testid="app-sidebar">
      <SidebarHeader className="gap-2 px-3 py-3">
        <Link
          to="/"
          onClick={closeMobile}
          className="flex items-center gap-2.5 rounded-md outline-none focus-visible:ring-2 focus-visible:ring-sidebar-ring"
        >
          <BrandMark />
          <span className="flex min-w-0 flex-col group-data-[collapsible=icon]:hidden">
            <span className="truncate text-sm font-semibold tracking-tight text-sidebar-foreground">
              DelegBench
            </span>
            <span className="truncate font-mono text-[10px] uppercase tracking-[0.16em] text-sidebar-foreground/80">
              delegation control room
            </span>
          </span>
        </Link>
      </SidebarHeader>
      <SidebarSeparator />
      <SidebarContent>
        <SidebarGroup className="py-1">
          <SidebarGroupLabel className="font-mono text-[10px] uppercase tracking-[0.16em]">
            Surfaces
          </SidebarGroupLabel>
          <SidebarGroupContent>
            <SidebarMenu>
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const isActive = active?.path === item.path;
                return (
                  <SidebarMenuItem key={item.path}>
                    <SidebarMenuButton
                      asChild
                      isActive={isActive}
                      tooltip={`${item.title} · ${item.code}`}
                      className="h-8 gap-2.5"
                    >
                      <Link
                        to={item.path}
                        onClick={closeMobile}
                        aria-current={isActive ? "page" : undefined}
                      >
                        <Icon className="size-4" aria-hidden="true" />
                        <span className="truncate">{item.title}</span>
                        <span className="ml-auto font-mono text-[10px] tracking-wider text-sidebar-foreground/80 group-data-[collapsible=icon]:hidden">
                          {item.code}
                        </span>
                      </Link>
                    </SidebarMenuButton>
                  </SidebarMenuItem>
                );
              })}
            </SidebarMenu>
          </SidebarGroupContent>
        </SidebarGroup>
      </SidebarContent>
      <SidebarSeparator />
      <SidebarFooter className="gap-2 p-2">
        <div className="flex flex-col gap-1 rounded-md border border-sidebar-border bg-background/35 px-2.5 py-2 text-[11px] leading-snug text-sidebar-foreground/85 group-data-[collapsible=icon]:hidden">
          <span className="font-mono text-[10px] uppercase tracking-[0.14em] text-sidebar-foreground/80">
            Simulation only
          </span>
          <span>Keys live in memory. Not production.</span>
          <span className="font-mono text-[10px] text-sidebar-foreground/80">
            ui 0.1.0 · contracts 1.0.0
          </span>
        </div>
        <SidebarMenu>
          <SidebarMenuItem>
            <SidebarMenuButton
              tooltip="Command palette (Ctrl/⌘ K)"
              onClick={() => {
                closeMobile();
                setCommandOpen(true);
              }}
              className="h-8 gap-2.5"
            >
              <Command className="size-4" aria-hidden="true" />
              <span>Command</span>
              <KbdGroup className="ml-auto group-data-[collapsible=icon]:hidden">
                <Kbd>⌘</Kbd>
                <Kbd>K</Kbd>
              </KbdGroup>
            </SidebarMenuButton>
          </SidebarMenuItem>
          <SidebarMenuItem>
            <SidebarMenuButton
              tooltip="Keyboard shortcuts (?)"
              onClick={() => {
                closeMobile();
                setShortcutsOpen(true);
              }}
              className="h-8 gap-2.5"
            >
              <Keyboard className="size-4" aria-hidden="true" />
              <span>Shortcuts</span>
              <Kbd className="ml-auto group-data-[collapsible=icon]:hidden">?</Kbd>
            </SidebarMenuButton>
          </SidebarMenuItem>
          <SidebarMenuItem>
            <SidebarMenuButton
              tooltip={state === "collapsed" ? "Expand sidebar (Ctrl/⌘ B)" : "Collapse sidebar (Ctrl/⌘ B)"}
              onClick={toggleSidebar}
              className="h-8 gap-2.5"
            >
              <PanelLeft className="size-4" aria-hidden="true" />
              <span>{state === "collapsed" ? "Expand" : "Collapse"}</span>
            </SidebarMenuButton>
          </SidebarMenuItem>
        </SidebarMenu>
      </SidebarFooter>
      <SidebarRail />
    </Sidebar>
  );
}
