import useLiveEvents from "../hooks/useLiveEvents";

import EnterpriseGraph from "../components/EnterpriseGraph";

function EnterpriseNetwork() {

  const {
    events
  } = useLiveEvents();

  return (

    <div
      style={{
        padding: "10px"
      }}
    >

      <h1
        style={{
          marginBottom: "25px",
          color: "#ffffff"
        }}
      >
        ENTERPRISE PROPAGATION NETWORK
      </h1>

      <p
        style={{
          color: "#94a3b8",
          marginBottom: "25px"
        }}
      >
        Real-time ransomware propagation,
        lateral movement, endpoint relationships,
        and enterprise attack spread visualization.
      </p>

      <EnterpriseGraph
        events={events}
      />

    </div>

  );

}

export default EnterpriseNetwork;
