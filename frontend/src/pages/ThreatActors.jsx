import { motion } from "framer-motion";

const actors = [

  {
    name: "LockBit",
    severity: "critical",
    mitre: ["T1021", "T1059", "T1486"],
    description:
      "Highly active ransomware group known for rapid enterprise-wide encryption and lateral movement.",
    confidence: 94
  },

  {
    name: "BlackCat / ALPHV",
    severity: "critical",
    mitre: ["T1078", "T1486", "T1003"],
    description:
      "Advanced ransomware operator using credential access, persistence, and double extortion.",
    confidence: 91
  },

  {
    name: "Cl0p",
    severity: "high",
    mitre: ["T1190", "T1021"],
    description:
      "Known for exploiting enterprise software vulnerabilities and mass extortion campaigns.",
    confidence: 87
  },

  {
    name: "Royal",
    severity: "high",
    mitre: ["T1059", "T1490"],
    description:
      "Uses PowerShell abuse and backup destruction prior to encryption impact.",
    confidence: 84
  },

  {
    name: "Akira",
    severity: "medium",
    mitre: ["T1078", "T1021"],
    description:
      "Targets enterprise VPNs and remote services for ransomware deployment.",
    confidence: 76
  }

];

function ThreatActors() {

  return (

    <div>

      <h1
        style={{
          color: "#ffffff",
          marginBottom: "20px"
        }}
      >
        THREAT ACTOR INTELLIGENCE
      </h1>

      <p
        style={{
          color: "#94a3b8",
          marginBottom: "30px"
        }}
      >
        Enterprise ransomware actor profiling,
        MITRE mapping, confidence scoring,
        and threat intelligence correlation.
      </p>

      <div
        style={{
          display: "grid",
          gridTemplateColumns:
            "repeat(auto-fit, minmax(320px, 1fr))",
          gap: "24px"
        }}
      >

        {actors.map((actor, index) => (

          <motion.div

            key={index}

            initial={{
              opacity: 0,
              y: 20
            }}

            animate={{
              opacity: 1,
              y: 0
            }}

            whileHover={{
              scale: 1.02
            }}

            style={{

              background:
                "rgba(10,15,25,0.92)",

              border:
                actor.severity === "critical"
                  ? "1px solid #ff1744"
                  : actor.severity === "high"
                  ? "1px solid #ff9800"
                  : "1px solid #00e5ff",

              borderRadius: "20px",

              padding: "24px",

              boxShadow:
                "0 0 25px rgba(0,0,0,0.25)"

            }}

          >

            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                marginBottom: "16px"
              }}
            >

              <h2
                style={{
                  margin: 0,
                  color: "#ffffff"
                }}
              >
                {actor.name}
              </h2>

              <div
                style={{
                  background:
                    actor.severity === "critical"
                      ? "#ff1744"
                      : actor.severity === "high"
                      ? "#ff9800"
                      : "#00e5ff",

                  padding: "6px 12px",

                  borderRadius: "20px",

                  fontWeight: "bold",

                  color: "#ffffff",

                  textTransform: "uppercase"
                }}
              >
                {actor.severity}
              </div>

            </div>

            <p
              style={{
                color: "#cbd5e1",
                lineHeight: 1.6
              }}
            >
              {actor.description}
            </p>

            <div
              style={{
                marginTop: "18px"
              }}
            >

              <strong
                style={{
                  color: "#ffffff"
                }}
              >
                MITRE Techniques
              </strong>

              <div
                style={{
                  display: "flex",
                  gap: "10px",
                  flexWrap: "wrap",
                  marginTop: "10px"
                }}
              >

                {actor.mitre.map((ttp, i) => (

                  <span
                    key={i}
                    style={{
                      background:
                        "rgba(255,255,255,0.06)",

                      padding: "8px 12px",

                      borderRadius: "12px",

                      color: "#00e5ff",

                      fontSize: "14px"
                    }}
                  >
                    {ttp}
                  </span>

                ))}

              </div>

            </div>

            <div
              style={{
                marginTop: "22px"
              }}
            >

              <strong
                style={{
                  color: "#ffffff"
                }}
              >
                Confidence Score
              </strong>

              <div
                style={{
                  height: "12px",
                  background:
                    "rgba(255,255,255,0.08)",

                  borderRadius: "20px",

                  marginTop: "10px",

                  overflow: "hidden"
                }}
              >

                <div
                  style={{
                    width:
                      `${actor.confidence}%`,

                    height: "100%",

                    background:
                      actor.severity === "critical"
                        ? "#ff1744"
                        : actor.severity === "high"
                        ? "#ff9800"
                        : "#00e5ff"
                  }}
                />

              </div>

              <div
                style={{
                  marginTop: "8px",
                  color: "#94a3b8"
                }}
              >
                {actor.confidence}% Match Confidence
              </div>

            </div>

          </motion.div>

        ))}

      </div>

    </div>

  );

}

export default ThreatActors;
