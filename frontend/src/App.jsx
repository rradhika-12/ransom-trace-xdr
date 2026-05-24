import "./styles/global.css";

import {
  BrowserRouter,
  Routes,
  Route
} from "react-router-dom";

import Sidebar from "./components/Sidebar";
import Topbar from "./components/Topbar";

import Dashboard from "./pages/Dashboard";
import LiveDetection from "./pages/LiveDetection";
import ThreatActors from "./pages/ThreatActors";
import EnterpriseNetwork from "./pages/EnterpriseNetwork";
import EvidenceVault from "./pages/EvidenceVault";
import LiveSOC from "./pages/LiveSOC";
import KillChain from "./pages/KillChain";
import Settings from "./pages/Settings";
import { useThreat } from "./context/useThreat";

function App() {

  const maturity = useThreat();

  return (

    <BrowserRouter>

      <div

  className={

    maturity.maturity_score >= 90

      ? "app-shell lockdown-critical"

      : maturity.maturity_score >= 75

      ? "app-shell lockdown"

      : "app-shell"

  }

>

        <Sidebar />

        <div className="main-area">

          <Topbar />

          <div className="page-content">

            <Routes>

              <Route
                path="/"
                element={<Dashboard />}
              />

              <Route
                path="/live"
                element={<LiveDetection />}
              />

              <Route
                path="/actors"
                element={<ThreatActors />}
              />

              <Route
                path="/network"
                element={<EnterpriseNetwork />}
              />

              <Route
                path="/evidence"
                element={<EvidenceVault />}
              />

              <Route
                path="/soc"
                element={<LiveSOC />}
              />

              <Route
                path="/killchain"
                element={<KillChain />}
              />

              <Route
                path="/settings"
                element={<Settings />}
              />

            </Routes>

            


          </div>

        </div>

      </div>

    </BrowserRouter>

  );

}

export default App;