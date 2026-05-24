import {
  useMemo,
  useState
} from "react";

import useLiveEvents from "../hooks/useLiveEvents";

import "./LiveDetection.css";

function LiveDetection() {

  const {
    events
  } = useLiveEvents();

  const [search, setSearch] =
    useState("");

  const [severityFilter, setSeverityFilter] =
    useState("ALL");

  // =====================================
  // FILTER EVENTS
  // =====================================

  const filtered = useMemo(() => {

    return events.filter((event) => {

      const matchesSearch =

        (
          event.host || ""
        ).toLowerCase().includes(
          search.toLowerCase()
        )

        ||

        (
          event.process_name || ""
        ).toLowerCase().includes(
          search.toLowerCase()
        )

        ||

        (
          event.mitre_stage || ""
        ).toLowerCase().includes(
          search.toLowerCase()
        );

      const matchesSeverity =

        severityFilter === "ALL"

        ||

        event.severity === severityFilter;

      return (
        matchesSearch &&
        matchesSeverity
      );

    });

  }, [

    events,
    search,
    severityFilter

  ]);

  return (

    <div className="live-page">

      {/* HEADER */}

      <div className="live-header">

        <div>

          <h1>
            LIVE ENTERPRISE DETECTION CONSOLE
          </h1>

          <p>

            Real-time ransomware detection,
            telemetry analysis,
            MITRE correlation,
            and enterprise event investigation.

          </p>

        </div>

      </div>

      {/* CONTROLS */}

      <div className="live-controls">

        <input

          type="text"

          placeholder="Search hosts, processes, MITRE..."

          value={search}

          onChange={(e) =>
            setSearch(e.target.value)
          }

          className="live-search"

        />

        <select

          value={severityFilter}

          onChange={(e) =>
            setSeverityFilter(e.target.value)
          }

          className="live-select"

        >

          <option value="ALL">
            ALL
          </option>

          <option value="low">
            LOW
          </option>

          <option value="medium">
            MEDIUM
          </option>

          <option value="high">
            HIGH
          </option>

          <option value="critical">
            CRITICAL
          </option>

        </select>

      </div>

      {/* LIVE EVENTS */}

      <div className="live-events-grid">

        {filtered.length === 0 && (

          <div className="live-empty">

            Waiting for enterprise telemetry...

          </div>

        )}

        {filtered.map((event, index) => (

          <div

            key={index}

            className={
              `live-card ${event.severity}`
            }

          >

            {/* TOP */}

            <div className="live-card-top">

              <div>

                <strong>

                  {
                    event.process_name
                    || "Unknown"
                  }

                </strong>

                <div className="live-stage">

                  {
                    event.mitre_stage
                    || "SAFE"
                  }

                </div>

              </div>

              <div
                className={
                  `live-badge ${event.severity}`
                }
              >

                {event.severity}

              </div>

            </div>

            {/* GRID */}

            <div className="live-grid">

              <div>
                <span>HOST</span>
                <p>{event.host || "Unknown"}</p>
              </div>

              <div>
                <span>USER</span>
                <p>{event.user || "Unknown"}</p>
              </div>

              <div>
                <span>SOURCE</span>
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

            {/* DETECTION */}

            <div className="live-detection">

              {event.detection_reason || "N/A"}

            </div>

          </div>

        ))}

      </div>

    </div>

  );

}

export default LiveDetection;
