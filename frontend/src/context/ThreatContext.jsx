import {
  useEffect,
  useState
} from "react";

import { ThreatContext } from "./ThreatStore";

import { getMaturity } from "../services/maturityApi";

export function ThreatProvider({

  children

}) {

  const [maturity, setMaturity] =
    useState({

      highest_stage: "SAFE",

      maturity_score: 0,

      threat_level: "LOW"

    });

  // =====================================
  // LOAD ATTACK MATURITY
  // =====================================

  useEffect(() => {

    const loadMaturity = async () => {

      try {

        const data =
          await getMaturity();

        setMaturity(data);

      } catch (err) {

        console.error(
          "Threat Context Error:",
          err
        );

      }

    };

    loadMaturity();

    const interval = setInterval(
      loadMaturity,
      4000
    );

    return () =>
      clearInterval(interval);

  }, []);

  return (

    <ThreatContext.Provider
      value={maturity}
    >

      {children}

    </ThreatContext.Provider>

  );

}
