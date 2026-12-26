import { motion } from "framer-motion";
import { Command, Keyboard, PanelLeft } from "lucide-react";
import { Link, useLocation } from "react-router-dom";

import { SPRING_TACTILE } from "@/components/motion";

import { Kbd, KbdGroup } from "@/components/ui/kbd";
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
import { NAV_GROUPS, NAV_ITEMS, findNavItem } from "@/lib/navigation";
import { cn } from "@/lib/utils";
import { useUiStore } from "@/stores/ui-store";

function BrandMark() {
  return (
    <span
      aria-hidden="true"
      className="flex size-7 shrink-0 items-center justify-center rounded-md bg-primary text-primary-foreground"
    >
      <svg viewBox="0 0 24 24" fill="none" className="size-4" stroke="currentColor" strokeWidth="2.2">
        <circle cx="6" cy="6.5" r="2.2" />
        <circle cx="18" cy="12" r="2.2" />
        <circle cx="6" cy="17.5" r="2.2" />
        <path d="M8.2 7.5 15.8 11M15.8 13 8.2 16.5" strokeLinecap="round" />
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
      <SidebarHeader className="flex h-14 justify-center px-3.5 py-0">
        <Link
          to="/"
          onClick={closeMobile}
          className="flex items-center gap-2.5 rounded-md px-1 outline-none focus-visible:ring-2 focus-visible:ring-sidebar-ring"
        >
          <BrandMark />
          <span className="truncate font-display text-[17px] font-semibold tracking-tight text-foreground group-data-[collapsible=icon]:hidden">
            DelegBench
          </span>
        </Link>
      </SidebarHeader>
      <SidebarSeparator className="mx-0 w-full" />
      <SidebarContent className="gap-1 py-2">
        {NAV_GROUPS.map((group) => {
          const items = NAV_ITEMS.filter((item) => item.group === group);
          return (
            <SidebarGroup key={group} className="px-2.5 py-1.5">
              <SidebarGroupLabel className="px-2 text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                {group}
              </SidebarGroupLabel>
              <SidebarGroupContent>
                <SidebarMenu className="gap-0.5">
                  {items.map((item) => {
                    const Icon = item.icon;
                    const isActive = active?.path === item.path;
                    return (
                      <SidebarMenuItem key={item.path}>
                        <SidebarMenuButton
                          asChild
                          isActive={isActive}
                          tooltip={item.title}
                          className={cn(
                            "relative h-8.5 gap-2.5 rounded-md px-2.5 text-[13px]",
                            isActive
                              ? "font-semibold text-foreground"
                              : "font-normal text-sidebar-foreground hover:text-foreground",
                          )}
                        >
                          <Link
                            to={item.path}
                            onClick={closeMobile}
                            aria-current={isActive ? "page" : undefined}
                          >
                            {isActive ? (
                              <motion.span
                                layoutId="sidebar-active-indicator"
                                aria-hidden="true"
                                transition={SPRING_TACTILE}
                                className="absolute inset-y-2 left-0.5 w-0.5 rounded-full bg-primary"
                              />
                            ) : null}
                            <Icon
                              className={cn(
                                "size-4 shrink-0",
                                isActive ? "text-primary" : "text-muted-foreground",
                              )}
                              aria-hidden="true"
                            />
                            <span className="truncate">{item.title}</span>
                          </Link>
                        </SidebarMenuButton>
                      </SidebarMenuItem>
                    );
                  })}
                </SidebarMenu>
              </SidebarGroupContent>
            </SidebarGroup>
          );
        })}
      </SidebarContent>
      <SidebarSeparator />
      <SidebarFooter className="gap-0.5 p-2.5">
        <SidebarMenu className="gap-0.5">
          <SidebarMenuItem>
            <SidebarMenuButton
              tooltip="Command palette (Ctrl/⌘ K)"
              onClick={() => {
                closeMobile();
                setCommandOpen(true);
              }}
              className="h-8 gap-2.5 rounded-md px-2.5 text-[13px] text-sidebar-foreground"
            >
              <Command className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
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
              className="h-8 gap-2.5 rounded-md px-2.5 text-[13px] text-sidebar-foreground"
            >
              <Keyboard className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
              <span>Shortcuts</span>
              <Kbd className="ml-auto group-data-[collapsible=icon]:hidden">?</Kbd>
            </SidebarMenuButton>
          </SidebarMenuItem>
          <SidebarMenuItem>
            <SidebarMenuButton
              tooltip={
                state === "collapsed" ? "Expand sidebar (Ctrl/⌘ B)" : "Collapse sidebar (Ctrl/⌘ B)"
              }
              onClick={toggleSidebar}
              className="h-8 gap-2.5 rounded-md px-2.5 text-[13px] text-sidebar-foreground"
            >
              <PanelLeft className="size-4 shrink-0 text-muted-foreground" aria-hidden="true" />
              <span>{state === "collapsed" ? "Expand" : "Collapse"}</span>
            </SidebarMenuButton>
          </SidebarMenuItem>
        </SidebarMenu>
      </SidebarFooter>
      <SidebarRail />
    </Sidebar>
  );
}
