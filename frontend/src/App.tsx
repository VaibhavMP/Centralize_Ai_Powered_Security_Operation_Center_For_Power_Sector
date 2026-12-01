import React, { useEffect, useState } from "react";
import { Navbar } from "./components/Navbar";
import { ArchitectureDocsPage } from "./pages/ArchitectureDocsPage";
import { DatasetLLMReviewPage } from "./pages/DatasetLLMReviewPage";
import { IncidentsPage } from "./pages/IncidentsPage";
import { MLDetectionLab } from "./pages/MLDetectionLab";
import { SOCDashboard } from "./pages/SOCDashboard";
import { fetchHealth } from "./services/api";
import type { PageKey } from "./types/soc";

export const App: React.FC = () => {
  const [page, setPage] = useState<PageKey>("overview");
  const [apiOnline, setApiOnline] = useState(false);

  useEffect(() => {
    void fetchHealth()
      .then((res) => setApiOnline(res.status === "ok"))
      .catch(() => setApiOnline(false));
  }, []);

  return (
    <div style={{ minHeight: "100vh", display: "flex", flexDirection: "column" }}>
      <Navbar activePage={page} onNavigate={setPage} apiOnline={apiOnline} />
      <main
        style={{
          flex: 1,
          width: "100%",
          maxWidth: "1400px",
          margin: "0 auto",
          padding: "24px 24px 48px",
        }}
      >
        {page === "overview" && <SOCDashboard onNavigate={setPage} />}
        {page === "incidents" && <IncidentsPage />}
        {page === "ml-lab" && <MLDetectionLab />}
        {page === "llm-review" && <DatasetLLMReviewPage />}
        {page === "architecture" && <ArchitectureDocsPage />}
      </main>
      <footer
        style={{
          borderTop: "1px solid rgba(255,255,255,0.06)",
          padding: "14px 24px",
          textAlign: "center",
          fontSize: "0.76rem",
          color: "var(--nf-text-muted)",
        }}
      >
        PRJ_223 • Centralised AI-Powered SOC for Power Sector • CEA Cyber Security Guidelines (2021) • SDG 9 &amp; SDG 16 • Offline Controlled Log-Import Prototype
      </footer>
    </div>
  );
};

export default App;
