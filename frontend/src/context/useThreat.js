import { useContext } from "react";

import { ThreatContext } from "./ThreatStore";

export function useThreat() {

  return useContext(
    ThreatContext
  );

}
