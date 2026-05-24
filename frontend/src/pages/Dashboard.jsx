import { motion } from "framer-motion";

import useLiveEvents from "../hooks/useLiveEvents";
import useDashboardMetrics from "../hooks/useDashboardMetrics";

function Dashboard() {

  const {
  events,
  connectionStatus
} = useLiveEvents();
  const metrics = useDashboardMetrics();

  return (

    <div className="dashboard-wrapper">

      {/* HERO SECTION */}

      <motion.div
        className="hero-section"

        initial={{ opacity: 0, y: -30 }}

        animate={{ opacity: 1, y: 0 }}

        transition={{ duration: 1 }}
      >

        <video
          autoPlay
          muted
          loop
          playsInline
          className="hero-video"
        >

          <source
            src="/src/assets/ransomware.mp4"
            type="video/mp4"
          />

        </video>

        {/* OVERLAY */}

       

      </motion.div>

      {/* METRIC GRID */}

      <div className="dashboard-grid">

        <motion.div

          whileHover={{
            scale: 1.04,
            y: -5
          }}

          className="metric-card critical"
        >

          <h2>
            Critical Threats
          </h2>

          <p>
            {metrics.critical}
          </p>

        </motion.div>

        <motion.div

          whileHover={{
            scale: 1.04,
            y: -5
          }}

          className="metric-card high"
        >

          <h2>
            High Risk
          </h2>

          <p>
            {metrics.high}
          </p>

        </motion.div>

        <motion.div

          whileHover={{
            scale: 1.04,
            y: -5
          }}

          className="metric-card medium"
        >

          <h2>
            Monitored
          </h2>

          <p>
            {metrics.medium}
          </p>

        </motion.div>

        <motion.div

          whileHover={{
            scale: 1.04,
            y: -5
          }}

          className="metric-card safe"
        >

          <h2>
            Protected Hosts
          </h2>

          <p>
            {metrics.protected_hosts}
          </p>

        </motion.div>

      </div>

      {/* LIVE FEED */}

      <div className="live-panel">

        <div className="live-panel-header">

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

          <h2>
            LIVE ENTERPRISE DETECTION STREAM
          </h2>

          <div className="live-dot">
            LIVE
          </div>

        </div>

        {events.length === 0 && (

          <motion.div

            className="event-card"

            animate={{
              opacity: [0.5, 1, 0.5]
            }}

            transition={{
              repeat: Infinity,
              duration: 2
            }}
          >

            Waiting for live enterprise telemetry...

          </motion.div>

        )}

        {events.slice(0, 6).map((event, index) => (

          <motion.div

            key={index}

            className={`event-card ${event.severity}`}

            initial={{
              opacity: 0,
              x: -20
            }}

            animate={{
              opacity: 1,
              x: 0
            }}

            transition={{
              duration: 0.4
            }}

            whileHover={{
              scale: 1.01
            }}
          >

            <div className="event-header">

              <span className="process-name">

                {
                  event.process_name ||
                  "Unknown Process"
                }

              </span>

              <span
                className={`severity-badge ${event.severity}`}
              >

                {
                  event.severity ||
                  "low"
                }

              </span>

            </div>

            <div className="event-body">

              <p>

                <strong>
                  MITRE:
                </strong>

                {
                  event.mitre_technique ||
                  "N/A"
                }

              </p>

              <p>

                <strong>
                  Detection:
                </strong>

                {
                  event.detection_reason ||
                  "Behavioral anomaly detected"
                }

              </p>

              <p>

                <strong>
                  Host:
                </strong>

                {
                  event.host ||
                  "Unknown"
                }

              </p>

              <p>

                <strong>
                  Source:
                </strong>

                {
                  event.source_ip ||
                  "Internal"
                }

              </p>

            </div>

          </motion.div>

        ))}

      </div>

    </div>
  );
}

export default Dashboard;