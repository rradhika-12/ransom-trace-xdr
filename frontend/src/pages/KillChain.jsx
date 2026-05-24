import {
  useState,
  useEffect
} from "react";

import { getAttackChain } from "../services/attackChainApi";

import snakeImage from "../assets/snake-killchain.png";

import "./KillChain.css";

const chainStages = [

  {
    key: "SAFE",
    label: "SAFE BASELINE",
    severity: "safe",
    mitre: "Trusted Activity",
    top: "70%",
    left: "8%"
  },

  {
    key: "Initial Access",
    label: "INITIAL ACCESS",
    severity: "low",
    mitre: "T1566",
    top: "18%",
    left: "23%"
  },

  {
    key: "Execution",
    label: "EXECUTION",
    severity: "medium",
    mitre: "T1059",
    top: "72%",
    left: "33%"
  },

  {
    key: "Credential Access",
    label: "CREDENTIAL ACCESS",
    severity: "high",
    mitre: "T1003",
    top: "18%",
    left: "48%"
  },

  {
    key: "Discovery",
    label: "DISCOVERY",
    severity: "high",
    mitre: "T1018",
    top: "72%",
    left: "58%"
  },

  {
    key: "Lateral Movement",
    label: "LATERAL MOVEMENT",
    severity: "critical",
    mitre: "T1021",
    top: "18%",
    left: "73%"
  },

  {
    key: "Defense Evasion",
    label: "DEFENSE EVASION",
    severity: "critical",
    mitre: "T1490",
    top: "72%",
    left: "83%"
  },

  {
    key: "Impact",
    label: "RANSOMWARE IMPACT",
    severity: "critical",
    mitre: "T1486",
    top: "72%",
    left: "94%"
  }

];

function KillChain() {

  // =====================================
  // STATE
  // =====================================

  const [chainData, setChainData] =
    useState([]);

  const [selectedStage, setSelectedStage] =
    useState("SAFE");

  // =====================================
  // LOAD BACKEND CHAIN
  // =====================================

  useEffect(() => {

    const loadChain = async () => {

      try {

        const data =
          await getAttackChain();

        setChainData(data);

      } catch (err) {

        console.error(
          "KillChain API Error:",
          err
        );

      }

    };

    loadChain();

    const interval = setInterval(
      loadChain,
      4000
    );

    return () =>
      clearInterval(interval);

  }, []);

  // =====================================
  // GROUP EVENTS
  // =====================================

  const grouped = {};

  chainData.forEach((stage) => {

    grouped[stage.stage] =
      stage.events || [];

  });

  // =====================================
  // TOTAL EVENTS
  // =====================================

  const totalEvents = chainData.reduce(

    (acc, stage) =>

      acc + stage.event_count,

    0

  );

  // =====================================
  // CURRENT STAGE EVENTS
  // =====================================

  const currentEvents =
    grouped[selectedStage] || [];

  // =====================================
  // UI
  // =====================================

  return (

    <div className="real-killchain-page">

      {/* HEADER */}

      <div className="real-killchain-header">

        <div>

          <h1>
            LIVE RANSOMWARE EVOLUTION ENGINE
          </h1>

          <p>
            Real-time enterprise attack progression,
            MITRE correlation,
            ransomware maturity,
            and forensic telemetry visualization.
          </p>

        </div>

      </div>

      {/* SNAKE */}

      <div className="snake-engine-wrapper">

        <img
          src={snakeImage}
          alt="Snake KillChain"
          className="snake-background"
        />

        {/* NODES */}

        {chainStages.map((stage) => {

          const stageEvents =
            grouped[stage.key] || [];

          const count =
            stageEvents.length;

          const percent = totalEvents
            ? Math.round((count / totalEvents) * 100)
            : 0;

          return (

            <div

              key={stage.key}

              className={

  `snake-stage-node ${stage.severity}

  ${count > 0 ? "active-node" : ""}`

}

              style={{
                top: stage.top,
                left: stage.left
              }}

              onClick={() =>
                setSelectedStage(stage.key)
              }

            >

              <div className="snake-node-header">

                <span>
                  {stage.mitre}
                </span>

                <div className="snake-node-percent">
                  {percent}%
                </div>

              </div>

              <h2>
                {stage.label}
              </h2>

              <div className="snake-event-counter">
                {count} Events
              </div>

            </div>

          );

        })}

      </div>

      {/* FORENSIC PANEL */}

      <div className="forensic-main-panel">

        <div className="forensic-header">

          <h2>
            FORENSIC DRILLDOWN
          </h2>

          <div>

            Stage:
            {" "}

            <strong>
              {selectedStage}
            </strong>

          </div>

        </div>

        {currentEvents.length === 0 && (

          <div className="forensic-empty">

            No telemetry currently mapped to this stage.

          </div>

        )}

        {currentEvents.map((event, index) => (

          <div
            key={index}
            className="forensic-live-card"
          >

            <div className="forensic-live-top">

              <strong>
                {event.process_name || "Unknown"}
              </strong>

              <span
                className={
                  `forensic-badge ${event.severity}`
                }
              >
                {event.severity}
              </span>

            </div>

            <div className="forensic-grid">

              <div>
                <span>HOST</span>
                <p>{event.host || "Unknown"}</p>
              </div>

              <div>
                <span>USER</span>
                <p>{event.user || "Unknown"}</p>
              </div>

              <div>
                <span>SOURCE IP</span>
                <p>{event.source_ip || "N/A"}</p>
              </div>

              <div>
                <span>DESTINATION</span>
                <p>{event.destination_ip || "N/A"}</p>
              </div>

              <div>
                <span>MITRE</span>
                <p>{event.mitre_technique || "N/A"}</p>
              </div>

              <div>
                <span>RISK</span>
                <p>{event.risk_score || 0}</p>
              </div>

            </div>

            <div className="forensic-detection">

              {event.detection_reason || "N/A"}

            </div>

          </div>

        ))}

      </div>

    </div>

  );

}

export default KillChain;
