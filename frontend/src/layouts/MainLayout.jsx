import { Outlet } from "react-router-dom";
import Sidebar from "../components/Sidebar";
import Topbar from "../components/Topbar";

function MainLayout() {
  return (
    <div className="app-shell">
      <Sidebar />

      <div className="main-content">
        <Topbar />

        <div className="page-container">
          <Outlet />
        </div>
      </div>
    </div>
  );
}

export default MainLayout;