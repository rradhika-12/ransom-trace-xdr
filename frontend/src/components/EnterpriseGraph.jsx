import ForceGraph2D from "react-force-graph-2d";

function EnterpriseGraph({ events }) {

  // =====================================
  // BUILD GRAPH
  // =====================================

  const nodes = [];

  const links = [];

  const added = new Set();

  events.forEach((event) => {

    const source =
      event.source_ip;

    const target =
      event.destination_ip;

    // =================================
    // SOURCE NODE
    // =================================

    if (source && !added.has(source)) {

      nodes.push({

        id: source,

        label: source,

        color:
          event.severity === "critical"
            ? "#ff1744"
            : event.severity === "high"
            ? "#ff9800"
            : "#00e5ff"

      });

      added.add(source);

    }

    // =================================
    // TARGET NODE
    // =================================

    if (target && !added.has(target)) {

      nodes.push({

        id: target,

        label: target,

        color: "#00ff99"

      });

      added.add(target);

    }

    // =================================
    // LINK
    // =================================

    if (source && target) {

      links.push({

        source,

        target,

        severity:
          event.severity || "low"

      });

    }

  });

  const graphData = {

    nodes,

    links

  };

  return (

    <div
      style={{
        height: "650px",
        background:
          "rgba(10,15,25,0.9)",
        borderRadius: "20px",
        overflow: "hidden",
        border:
          "1px solid rgba(255,255,255,0.05)"
      }}
    >

      <ForceGraph2D

        graphData={graphData}

        backgroundColor="#050b16"

        nodeLabel="label"

        linkDirectionalParticles={3}

        linkDirectionalParticleSpeed={0.004}

        nodeCanvasObject={(node, ctx) => {

          ctx.beginPath();

          ctx.arc(
            node.x,
            node.y,
            8,
            0,
            2 * Math.PI,
            false
          );

          ctx.fillStyle =
            node.color;

          ctx.fill();

          ctx.font = "12px Sans-Serif";

          ctx.fillStyle = "#ffffff";

          ctx.fillText(
            node.label,
            node.x + 12,
            node.y + 4
          );

        }}

        linkColor={(link) =>

          link.severity === "critical"
            ? "#ff1744"
            : link.severity === "high"
            ? "#ff9800"
            : "#00e5ff"

        }

      />

    </div>

  );

}

export default EnterpriseGraph;
