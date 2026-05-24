import {
  useEffect,
  useState
} from "react";

import { getMaturity } from "../services/maturityApi";

function Topbar() {

  const [maturity, setMaturity] =
    useState({

      highest_stage: "SAFE",

      maturity_score: 0,

      threat_level: "LOW"

    });

  // =====================================
  // LOAD MATURITY
  // =====================================

  useEffect(() => {

    const loadMaturity = async () => {

      try {

        const data =
          await getMaturity();

        setMaturity(data);

      } catch (err) {

        console.error(
          "Maturity API Error:",
          err
        );

      }

    };

    loadMaturity();

    const interval = setInterval(
      loadMaturity,
      4000
    );

    return () =>
      clearInterval(interval);

  }, []);

  // =====================================
  // THREAT COLORS
  // =====================================

  const threatColor =

    maturity.threat_level === "CRITICAL"
      ? "#ff1744"

      : maturity.threat_level === "HIGH"
      ? "#ff9800"

      : maturity.threat_level === "MEDIUM"
      ? "#00e5ff"

      : "#00ff99";

  // =====================================
  // UI
  // =====================================

  return (

    <div className="topbar">

      {/* LEFT */}

      <div>

        <h1 className="brand-title">
          Ransom Trace
        </h1>

        <p className="brand-subtitle">

          Enterprise Ransomware
          Interception Platform

        </p>

      </div>

      {/* RIGHT */}

      <div
        className="threat-indicator"

        style={{

          border:
            `1px solid ${threatColor}`,

          color:
            threatColor,

          boxShadow:
            `0 0 20px ${threatColor}55`

        }}
      >

        <div>

          THREAT LEVEL:
          {" "}

          <strong>
            {maturity.threat_level}
          </strong>

        </div>

        <div
          style={{
            marginTop: "6px",
            fontSize: "13px",
            opacity: 0.85
          }}
        >

          Current Stage:
          {" "}

          {maturity.highest_stage}

        </div>

      </div>

    </div>

  );
}

export default Topbar;
