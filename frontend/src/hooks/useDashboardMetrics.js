import { useEffect, useState } from "react";

function useDashboardMetrics() {

  const [metrics, setMetrics] = useState({

    critical: 0,

    high: 0,

    medium: 0,

    protected_hosts: 0
  });

  useEffect(() => {

    async function fetchMetrics() {

      try {

        const response = await fetch(
          "http://127.0.0.1:8000/dashboard/metrics"
        );

        const data = await response.json();

        setMetrics(data);

      } catch (err) {

        console.error(err);
      }
    }

    fetchMetrics();

    const interval = setInterval(
      fetchMetrics,
      3000
    );

    return () => clearInterval(interval);

  }, []);

  return metrics;
}

export default useDashboardMetrics;