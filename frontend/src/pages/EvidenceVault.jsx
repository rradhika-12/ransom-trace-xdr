import useLiveEvents from "../hooks/useLiveEvents";

import "./EvidenceVault.css";

function EvidenceVault() {

  const {
    events
  } = useLiveEvents();

  return (

    <div className="vault-page">

      {/* HEADER */}

      <div className="vault-header">

        <h1>
          ENTERPRISE EVIDENCE VAULT
        </h1>

        <p>

          Real-time ransomware evidence,
          forensic telemetry,
          provenance correlation,
          and attack-chain proof collection.

        </p>

      </div>

      {/* GRID */}

      <div className="vault-grid">

        {events.length === 0 && (

          <div className="vault-empty">

            Waiting for forensic telemetry...

          </div>

        )}

        {events.map((event, index) => (

          <div

            key={index}

            className={
              `vault-card ${event.severity}`
            }

          >

            {/* TOP */}

            <div className="vault-top">

              <div>

                <strong>

                  {
                    event.process_name
                    || "Unknown Process"
                  }

                </strong>

                <div className="vault-stage">

                  {
                    event.mitre_stage
                    || "SAFE"
                  }

                </div>

              </div>

              <div
                className={
                  `vault-badge ${event.severity}`
                }
              >

                {event.severity}

              </div>

            </div>

            {/* EVIDENCE GRID */}

            <div className="vault-info-grid">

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

            {/* HASH */}

            <div className="vault-hash">

              <span>EVIDENCE HASH</span>

              <p>

                {
                  event.evidence_hash
                  || "No hash available"
                }

              </p>

            </div>

            {/* DETECTION */}

            <div className="vault-detection">

              {event.detection_reason || "N/A"}

            </div>

            {/* SIGNATURE */}

            <div className="vault-signature">

              {event.signature_difference || "N/A"}

            </div>

          </div>

        ))}

      </div>

    </div>

  );

}

export default EvidenceVault;
