import { Route, Routes, useLocation } from "react-router-dom";

import { PageTransition } from "@/components/motion";
import { AppShell } from "@/components/shell/AppShell";
import { AttackLabPage } from "@/pages/AttackLabPage";
import { BenchmarkResultsPage } from "@/pages/BenchmarkResultsPage";
import { DashboardPage } from "@/pages/DashboardPage";
import { LiveSimulationPage } from "@/pages/LiveSimulationPage";
import { NotFoundPage } from "@/pages/NotFoundPage";
import { PqcLabPage } from "@/pages/PqcLabPage";
import { RunsPage } from "@/pages/RunsPage";
import { TokenInspectorPage } from "@/pages/TokenInspectorPage";

export default function App() {
  const location = useLocation();
  return (
    <AppShell>
      <PageTransition key={location.pathname}>
        <Routes location={location}>
          <Route path="/" element={<DashboardPage />} />
          <Route path="/live" element={<LiveSimulationPage />} />
          <Route path="/results" element={<BenchmarkResultsPage />} />
          <Route path="/pqc" element={<PqcLabPage />} />
          <Route path="/attacks" element={<AttackLabPage />} />
          <Route path="/inspector" element={<TokenInspectorPage />} />
          <Route path="/runs" element={<RunsPage />} />
          <Route path="*" element={<NotFoundPage />} />
        </Routes>
      </PageTransition>
    </AppShell>
  );
}
