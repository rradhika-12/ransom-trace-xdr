import {
  FiShield,
  FiMonitor,
  FiActivity,
  FiCpu,
  FiWifi,
  FiDatabase,
  FiRadio,
  FiSettings
} from "react-icons/fi";

import { Link } from "react-router-dom";

function Sidebar() {
  return (
    <div className="sidebar">

      <div className="sidebar-logo">
        Shield XDR
      </div>

      <div className="sidebar-menu">

        <Link to="/" className="menu-item">
          <FiShield />
          <span>Dashboard</span>
        </Link>

        <Link to="/live" className="menu-item">
          <FiMonitor />
          <span>Live Detection</span>
        </Link>

        <Link to="/killchain" className="menu-item">
          <FiActivity />
          <span>Kill Chain</span>
        </Link>

        <Link to="/actors" className="menu-item">
          <FiCpu />
          <span>Threat Actors</span>
        </Link>

        <Link to="/network" className="menu-item">
          <FiWifi />
          <span>Enterprise Network</span>
        </Link>

        <Link to="/evidence" className="menu-item">
          <FiDatabase />
          <span>Evidence Vault</span>
        </Link>

        <Link to="/soc" className="menu-item">
          <FiRadio />
          <span>Live SOC</span>
        </Link>

        <Link to="/settings" className="menu-item">
          <FiSettings />
          <span>Settings</span>
        </Link>

      </div>

    </div>
  );
}

export default Sidebar;