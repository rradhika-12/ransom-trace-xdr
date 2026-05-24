import { useEffect } from "react";

import "./ThreatAlertModal.css";

function ThreatAlertModal({

  event,

  onClose

}) {

  // =====================================
  // PLAY SIREN ONLY FOR ENTERPRISE ATTACKS
  // =====================================

  useEffect(() => {

    if (!event) return;

    const criticalEnterpriseAttack = [

      "lateral_movement",

      "encryption_behavior",

      "c2_communication",

      "shadow_copy_deletion"

    ];

    const shouldPlaySiren =

      criticalEnterpriseAttack.includes(
        event.event_type
      )

      ||

      event.encryption_indicator === true

      ||

      event.lateral_movement === true

      ||

      event.c2_indicator === true;

    if (!shouldPlaySiren) return;

    const audio = new Audio(
      "/sounds/siren.mp3"
    );

    audio.volume = 1;

    audio.play().catch(() => {

      console.warn(
        "Audio autoplay blocked"
      );

    });

  }, [event]);

  // =====================================
  // NO EVENT
  // =====================================

  if (!event) return null;

  // =====================================
  // SAFE
  // =====================================

  const handleSafe = () => {

    console.log(
      "[SOC] Threat ignored once."
    );

    onClose();

  };

  // =====================================
  // UNSAFE
  // =====================================

  const handleUnsafe = () => {

    alert(

      "CRITICAL RESPONSE INITIATED\n\n"

      + "• SOC escalation triggered\n"
      + "• Endpoint isolation recommended\n"
      + "• Threat evidence preserved\n"
      + "• Enterprise monitoring elevated\n"
      + "• Deception routing prepared\n"
      + "• Ransomware containment initiated"

    );

    onClose();

  };

  // =====================================
  // UI
  // =====================================

  return (

    <div className="threat-overlay">

      <div className="threat-modal">

        {/* HEADER */}

        <div className="threat-header">

          <h1>
            ⚠ ACTIVE RANSOMWARE THREAT
          </h1>

          <div
            className={`threat-badge ${event.severity || "critical"}`}
          >

            {
              event.severity?.toUpperCase()
              || "CRITICAL"
            }

          </div>

        </div>

        {/* CONTENT */}

        <div className="threat-content">

          <div className="threat-grid">

            <div className="threat-item">

              <span>Host</span>

              <strong>
                {event.host || "Unknown"}
              </strong>

            </div>

            <div className="threat-item">

              <span>User</span>

              <strong>
                {event.user || "Unknown"}
              </strong>

            </div>

            <div className="threat-item">

              <span>Source IP</span>

              <strong>
                {event.source_ip || "N/A"}
              </strong>

            </div>

            <div className="threat-item">

              <span>Destination IP</span>

              <strong>
                {event.destination_ip || "N/A"}
              </strong>

            </div>

            <div className="threat-item">

              <span>MITRE</span>

              <strong>
                {
                  event.mitre_technique
                  || "N/A"
                }
              </strong>

            </div>

            <div className="threat-item">

              <span>Attack Stage</span>

              <strong>
                {
                  event.mitre_stage
                  || "Unknown"
                }
              </strong>

            </div>

            <div className="threat-item">

              <span>Risk Score</span>

              <strong>
                {
                  event.risk_score
                  || 0
                }%
              </strong>

            </div>

            <div className="threat-item">

              <span>Threat Actor</span>

              <strong>
                {
                  event.actor_match
                  || "Unknown"
                }
              </strong>

            </div>

          </div>

          {/* DETECTION */}

          <div className="threat-section">

            <h3>
              Detection Analysis
            </h3>

            <p>

              {
                event.detection_reason
                || "Behavioral anomaly detected."
              }

            </p>

          </div>

          {/* SIGNATURE DIFFERENCE */}

          <div className="threat-section">

            <h3>
              Signature Difference
            </h3>

            <p>

              {
                event.signature_difference
                || "No signature difference available."
              }

            </p>

          </div>

          {/* RESPONSE */}

          <div className="threat-section">

            <h3>
              Recommended Response
            </h3>

            <p>

              {
                event.recommended_action
                || "Investigate immediately."
              }

            </p>

          </div>

        </div>

        {/* BUTTONS */}

        <div className="threat-buttons">

          <button
            className="safe-btn"
            onClick={handleSafe}
          >

            SAFE — IGNORE ONCE

          </button>

          <button
            className="danger-btn"
            onClick={handleUnsafe}
          >

            UNSAFE — RESPOND NOW

          </button>

        </div>

      </div>

    </div>
  );
}

export default ThreatAlertModal;
