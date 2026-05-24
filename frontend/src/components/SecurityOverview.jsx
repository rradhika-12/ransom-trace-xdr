import {
  AreaChart,
  Area,
  XAxis,
  Tooltip,
  ResponsiveContainer
} from "recharts";

import "./SecurityOverview.css";

const data = [

  { time: "01", threats: 4 },

  { time: "02", threats: 7 },

  { time: "03", threats: 3 },

  { time: "04", threats: 9 },

  { time: "05", threats: 6 },

  { time: "06", threats: 12 }
];

function SecurityOverview() {

  return (

    <div className="security-grid">

      <div className="metric-card danger">

        <h3>ACTIVE THREATS</h3>

        <h1>12</h1>

        <span>+4 today</span>

      </div>

      <div className="metric-card">

        <h3>ENDPOINTS</h3>

        <h1>148</h1>

        <span>All monitored</span>

      </div>

      <div className="metric-card warning">

        <h3>LATERAL MOVEMENT</h3>

        <h1>3</h1>

        <span>Blocked attempts</span>

      </div>

      <div className="metric-card success">

        <h3>SAFE NODES</h3>

        <h1>97%</h1>

        <span>Healthy infrastructure</span>

      </div>

      <div className="chart-card">

        <h3>RANSOMWARE ACTIVITY TREND</h3>

        <ResponsiveContainer
          width="100%"
          height={250}
        >

          <AreaChart data={data}>

            <XAxis dataKey="time" />

            <Tooltip />

            <Area
              type="monotone"
              dataKey="threats"
              stroke="#ff2e63"
              fill="#ff2e63"
            />

          </AreaChart>

        </ResponsiveContainer>

      </div>

    </div>
  );
}

export default SecurityOverview;