import { useEffect, useRef, useState } from "react";

function useLiveEvents() {

  const [events, setEvents] = useState([]);

  const [connectionStatus, setConnectionStatus] =
    useState("connecting");

  const socketRef = useRef(null);

  useEffect(() => {

    let reconnectTimeout;

    const connectWebSocket = () => {

      const socket = new WebSocket(
        "ws://127.0.0.1:8000/ws/live"
      );

      socketRef.current = socket;

      // =========================
      // CONNECTED
      // =========================

      socket.onopen = () => {

        console.log(
          "[SOC LIVE] Connected"
        );

        setConnectionStatus("connected");

      };

      // =========================
      // RECEIVE EVENTS
      // =========================

      socket.onmessage = (event) => {

        try {

          const data = JSON.parse(event.data);

          setEvents((prev) => {

            const updated = [

              {
                ...data,
                received_at: Date.now()
              },

              ...prev

            ];

            // LIMIT EVENTS
            return updated.slice(0, 100);

          });

        } catch (err) {

          console.error(
            "[SOC LIVE] Invalid Event",
            err
          );

        }

      };

      // =========================
      // ERRORS
      // =========================

      socket.onerror = (error) => {

        console.error(
          "[SOC LIVE] WebSocket Error",
          error
        );

        setConnectionStatus("error");

      };

      // =========================
      // DISCONNECTED
      // =========================

      socket.onclose = () => {

        console.warn(
          "[SOC LIVE] Disconnected"
        );

        setConnectionStatus("reconnecting");

        reconnectTimeout = setTimeout(() => {

          connectWebSocket();

        }, 3000);

      };

    };

    connectWebSocket();

    return () => {

      clearTimeout(reconnectTimeout);

      if (socketRef.current) {

        socketRef.current.close();

      }

    };

  }, []);

  return {

    events,

    connectionStatus

  };

}

export default useLiveEvents;