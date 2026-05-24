import { useState, useEffect } from "react";

import { motion } from "framer-motion";

import {
  ComposableMap,
  Geographies,
  Geography,
  Line,
  Marker
} from "react-simple-maps";

import "./LiveSOC.css";

import useLiveEvents from "../hooks/useLiveEvents";

import ThreatAlertModal from "../components/ThreatAlertModal";
import { geoCoordinates } from "../utils/geoMap";

const geoUrl =
  "https://cdn.jsdelivr.net/npm/world-atlas@2/countries-110m.json";

  function buildAttackLines(events) {

  return events
    .filter(
      (event) =>

        event.source_ip &&
        event.destination_ip &&

        geoCoordinates[event.source_ip] &&
        geoCoordinates[event.destination_ip]
    )

    .map((event) => ({

      source:
      geoCoordinates[event.source_ip],

      target:
      geoCoordinates[event.destination_ip],

      severity:
      event.severity || "low"

    }));

}

function LiveSOC() {

  const {
  events,
  connectionStatus
} = useLiveEvents();

const attackLines =
  buildAttackLines(events);

  const [alertEvent, setAlertEvent] = useState(null);
  
  useEffect(() => {

  if (events.length === 0) return;

  const latest = events[0];

  const criticalEnterpriseAttack = [

  "lateral_movement",

  "encryption_behavior",

  "c2_communication",

  "shadow_copy_deletion"

];

const shouldTrigger =

  criticalEnterpriseAttack.includes(
    latest.event_type
  )

  ||

  latest.encryption_indicator === true

  ||

  latest.lateral_movement === true

  ||

  latest.c2_indicator === true;

  const isDifferentEvent =
    alertEvent?.id !== latest?.id;

  if (shouldTrigger && isDifferentEvent) {

    const timer = setTimeout(() => {

      setAlertEvent(latest);

    }, 0);

    return () => clearTimeout(timer);
  }

}, [events, alertEvent]);

  

  return (

    <>

      <ThreatAlertModal
        event={alertEvent}
        onClose={() => setAlertEvent(null)}
      />

      <div className="soc-wrapper">

        {/* LEFT PANEL */}

        <div className="soc-left">

          <div className="soc-card">

            <h3>LIVE THREAT FEED</h3>

            {events.slice(0, 4).map((event, index) => (

              <div
                key={index}
                className={`threat-item ${event.severity || "low"}`}
              >

                {event.detection_reason || "Suspicious activity detected"}

              </div>

            ))}

          </div>

          <div className="soc-card">

            <h3>TOP TTPs</h3>

            <ul>

              <li>T1059 - Command Execution</li>

              <li>T1021 - Remote Services</li>

              <li>T1486 - Data Encryption</li>

              <li>T1078 - Valid Accounts</li>

            </ul>

          </div>

        </div>

        {/* CENTER MAP */}

        <div className="soc-center">

          <div className="soc-map-card">

            <div className="map-header">

              <h2>RANSONTRACE GLOBAL THREAT GRID</h2>

              <div className="live-badge">
                LIVE
              </div>

            </div>

            <ComposableMap
              projectionConfig={{
                scale: 160
              }}
            >

              <Geographies geography={geoUrl}>

                {({ geographies }) =>

                  geographies.map((geo) => (

                    <Geography

                      key={geo.rsmKey}

                      geography={geo}

                      style={{

                        default: {
                          fill: "#0e2238",
                          stroke: "#23384f",
                          strokeWidth: 0.4
                        },

                        hover: {
                          fill: "#ff3b3b"
                        },

                        pressed: {
                          fill: "#ff3b3b"
                        }
                      }}
                    />
                  ))
                }

              </Geographies>

              {attackLines.map((attack, index) => (

                <Line

                style={{
  animation:
    "pulseLine 2s infinite"
}}

                  key={index}

                  from={attack.source}

                  to={attack.target}

                  stroke={
                    attack.severity === "critical"
                      ? "#ff2e63"
                      : attack.severity === "high"
                      ? "#ff9800"
                      : "#00e5ff"
                  }

                  strokeWidth={3}

                  strokeLinecap="round"
                />
              ))}

              {attackLines.map((attack, index) => (

                <Marker
                  key={index}
                  coordinates={attack.target}
                >

                  <motion.circle

                    r={6}

                    fill="#ff2e63"

                    animate={{
                      scale: [1, 1.8, 1]
                    }}

                    transition={{
                      repeat: Infinity,
                      duration: 2
                    }}
                  />

                </Marker>
              ))}

            </ComposableMap>

          </div>

          {/* LIVE EVENTS */}

          <div className="events-panel">

            <h3>LIVE ENTERPRISE ATTACK STREAM</h3>

            <div
  style={{
    marginBottom: "15px",
    color:
      connectionStatus === "connected"
        ? "#00ff99"
        : connectionStatus === "reconnecting"
        ? "#ff9800"
        : "#ff2e63",
    fontWeight: "bold"
  }}
>
  WebSocket Status:
  {" "}
  {connectionStatus.toUpperCase()}
</div>

            {events.length === 0 && (

              <div className="event-row">

                Waiting for live ransomware telemetry...

              </div>

            )}

            {events.map((event, index) => (

              <motion.div

                key={index}

                className="event-row"

                animate={{

                  boxShadow: [

                    "0 0 5px rgba(255,0,0,0.1)",

                    "0 0 20px rgba(255,0,0,0.4)",

                    "0 0 5px rgba(255,0,0,0.1)"
                  ]
                }}

                transition={{
                  repeat: Infinity,
                  duration: 2
                }}
              >

                <div>

                  <strong>

                    {event.host || "Unknown Host"}

                  </strong>

                </div>

                <div>

                  {event.source_ip || "Unknown IP"}

                </div>

                <div>

                  {event.detection_reason || "Detection Triggered"}

                </div>

                <div
                  className={`severity ${event.severity || "low"}`}
                >

                  {event.severity || "low"}

                </div>

              </motion.div>

            ))}

          </div>

        </div>

        {/* RIGHT PANEL */}

        <div className="soc-right">

          <div className="soc-card">

            <h3>TOP TARGETED COUNTRIES</h3>

            <ul>

              <li>USA</li>

              <li>Germany</li>

              <li>India</li>

              <li>Japan</li>

            </ul>

          </div>

          <div className="soc-card">

            <h3>TOP RANSOMWARE GROUPS</h3>

            <ul>

              <li>LockBit</li>

              <li>BlackCat</li>

              <li>Cl0p</li>

              <li>Royal</li>

            </ul>

          </div>

          <div className="soc-card">

            <h3>ENTERPRISE STATUS</h3>

            <div className="status-box">

              Threat Level:

              {events.length > 0
                ? " ELEVATED"
                : " NORMAL"}

            </div>

          </div>

        </div>

      </div>

    </>
  );
}

export default LiveSOC;
