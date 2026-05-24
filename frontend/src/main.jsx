import React from "react";

import ReactDOM from "react-dom/client";

import App from "./App";

import {
  ThreatProvider
} from "./context/ThreatContext";

ReactDOM.createRoot(
  document.getElementById("root")
).render(

  <React.StrictMode>

    <ThreatProvider>

      <App />

    </ThreatProvider>

  </React.StrictMode>

);
