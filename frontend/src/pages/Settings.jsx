import { useState } from "react";

import "./Settings.css";

function Settings() {

  const [settings, setSettings] =
    useState({

      // =====================================
      // DETECTION
      // =====================================

      lowRisk: 40,

      highRisk: 70,

      criticalRisk: 90,

      // =====================================
      // RESPONSE
      // =====================================

      enableSiren: true,

      autoIsolation: true,

      deceptionMode: true,

      shadowRouting: true,

      // =====================================
      // TELEMETRY
      // =====================================

      telemetryRefresh: 4,

      eventRetention: 30,

      lockdownVisuals: true,

      analystMode: true,

      // =====================================
      // THREAT INTEL APIs
      // =====================================

      virusTotalKey: "",

      abuseIPDBKey: "",

      otxKey: "",

      malwareBazaarKey: "",

      urlHausKey: "",

      mispKey: "",

      mitreTaxiiUrl: "",

      cisaKevFeed: true,

      chainAbuseKey: "",

      ransomWhereKey: "",

      shodanKey: "",

      censysKey: "",

      greynoiseKey: "",

      hybridAnalysisKey: "",

      joeSandboxKey: "",

      openPhishKey: "",

      phishTankKey: "",

      syncInterval: 30

    });

  // =====================================
  // UPDATE
  // =====================================

  const update = (key, value) => {

    setSettings({

      ...settings,

      [key]: value

    });

  };

  return (

    <div className="settings-page">

      {/* HEADER */}

      <div className="settings-header">

        <h1>
          ENTERPRISE CONTROL CENTER
        </h1>

        <p>

          Enterprise ransomware platform
          configuration,
          OSINT integration,
          telemetry tuning,
          and response orchestration.

        </p>

      </div>

      {/* GRID */}

      <div className="settings-grid">

        {/* DETECTION */}

        <div className="settings-card">

          <h2>
            Detection Thresholds
          </h2>

          <div className="settings-group">

            <label>
              Low Risk Threshold
            </label>

            <input
              type="number"
              value={settings.lowRisk}
              onChange={(e) =>
                update(
                  "lowRisk",
                  e.target.value
                )
              }
            />

          </div>

          <div className="settings-group">

            <label>
              High Risk Threshold
            </label>

            <input
              type="number"
              value={settings.highRisk}
              onChange={(e) =>
                update(
                  "highRisk",
                  e.target.value
                )
              }
            />

          </div>

          <div className="settings-group">

            <label>
              Critical Threshold
            </label>

            <input
              type="number"
              value={settings.criticalRisk}
              onChange={(e) =>
                update(
                  "criticalRisk",
                  e.target.value
                )
              }
            />

          </div>

        </div>

        {/* RESPONSE */}

        <div className="settings-card">

          <h2>
            Response Controls
          </h2>

          <div className="toggle-row">

            <span>
              Enable Siren
            </span>

            <input
              type="checkbox"
              checked={settings.enableSiren}
              onChange={(e) =>
                update(
                  "enableSiren",
                  e.target.checked
                )
              }
            />

          </div>

          <div className="toggle-row">

            <span>
              Auto Isolation
            </span>

            <input
              type="checkbox"
              checked={settings.autoIsolation}
              onChange={(e) =>
                update(
                  "autoIsolation",
                  e.target.checked
                )
              }
            />

          </div>

          <div className="toggle-row">

            <span>
              Deception Mode
            </span>

            <input
              type="checkbox"
              checked={settings.deceptionMode}
              onChange={(e) =>
                update(
                  "deceptionMode",
                  e.target.checked
                )
              }
            />

          </div>

          <div className="toggle-row">

            <span>
              Shadow Routing
            </span>

            <input
              type="checkbox"
              checked={settings.shadowRouting}
              onChange={(e) =>
                update(
                  "shadowRouting",
                  e.target.checked
                )
              }
            />

          </div>

        </div>

        {/* TELEMETRY */}

        <div className="settings-card">

          <h2>
            Telemetry Engine
          </h2>

          <div className="settings-group">

            <label>
              WebSocket Refresh (sec)
            </label>

            <input
              type="number"
              value={settings.telemetryRefresh}
              onChange={(e) =>
                update(
                  "telemetryRefresh",
                  e.target.value
                )
              }
            />

          </div>

          <div className="settings-group">

            <label>
              Event Retention (days)
            </label>

            <input
              type="number"
              value={settings.eventRetention}
              onChange={(e) =>
                update(
                  "eventRetention",
                  e.target.value
                )
              }
            />

          </div>

          <div className="toggle-row">

            <span>
              Lockdown Visuals
            </span>

            <input
              type="checkbox"
              checked={settings.lockdownVisuals}
              onChange={(e) =>
                update(
                  "lockdownVisuals",
                  e.target.checked
                )
              }
            />

          </div>

          <div className="toggle-row">

            <span>
              Analyst Mode
            </span>

            <input
              type="checkbox"
              checked={settings.analystMode}
              onChange={(e) =>
                update(
                  "analystMode",
                  e.target.checked
                )
              }
            />

          </div>

        </div>

        {/* OSINT */}

        <div className="settings-card">

          <h2>
            OSINT API Integration
          </h2>

          <div className="settings-group">

            <label>
              VirusTotal API Key
            </label>

            <input
              type="password"
              value={settings.virusTotalKey}
              onChange={(e) =>
                update(
                  "virusTotalKey",
                  e.target.value
                )
              }
            />

          </div>

          <div className="settings-group">

            <label>
              AbuseIPDB API Key
            </label>

            <input
              type="password"
              value={settings.abuseIPDBKey}
              onChange={(e) =>
                update(
                  "abuseIPDBKey",
                  e.target.value
                )
              }
            />

          </div>

          <div className="settings-group">

            <label>
              AlienVault OTX API Key
            </label>

            <input
              type="password"
              value={settings.otxKey}
              onChange={(e) =>
                update(
                  "otxKey",
                  e.target.value
                )
              }
            />

          </div>

          <div className="settings-group">

            <label>
              MalwareBazaar API Key
            </label>

            <input
              type="password"
              value={settings.malwareBazaarKey}
              onChange={(e) =>
                update(
                  "malwareBazaarKey",
                  e.target.value
                )
              }
            />

          </div>

          <div className="settings-group">

            <label>
              URLHaus API Key
            </label>

            <input
              type="password"
              value={settings.urlHausKey}
              onChange={(e) =>
                update(
                  "urlHausKey",
                  e.target.value
                )
              }
            />

          </div>

          <div className="settings-group">

            <label>
              MISP API Key
            </label>

            <input
              type="password"
              value={settings.mispKey}
              onChange={(e) =>
                update(
                  "mispKey",
                  e.target.value
                )
              }
            />

          </div>

          <div className="settings-group">

            <label>
              MITRE TAXII Feed URL
            </label>

            <input
              type="text"
              value={settings.mitreTaxiiUrl}
              onChange={(e) =>
                update(
                  "mitreTaxiiUrl",
                  e.target.value
                )
              }
            />

          </div>

          <div className="settings-group">

            <label>
              ChainAbuse API Key
            </label>

            <input
              type="password"
              value={settings.chainAbuseKey}
              onChange={(e) =>
                update(
                  "chainAbuseKey",
                  e.target.value
                )
              }
            />

          </div>

          <div className="settings-group">

            <label>
              RansomWhere API Key
            </label>

            <input
              type="password"
              value={settings.ransomWhereKey}
              onChange={(e) =>
                update(
                  "ransomWhereKey",
                  e.target.value
                )
              }
            />

          </div>

          <div className="settings-group">

            <label>
              Shodan API Key
            </label>

            <input
              type="password"
              value={settings.shodanKey}
              onChange={(e) =>
                update(
                  "shodanKey",
                  e.target.value
                )
              }
            />

          </div>

          <div className="settings-group">

            <label>
              Censys API Key
            </label>

            <input
              type="password"
              value={settings.censysKey}
              onChange={(e) =>
                update(
                  "censysKey",
                  e.target.value
                )
              }
            />

          </div>

          <div className="settings-group">

            <label>
              GreyNoise API Key
            </label>

            <input
              type="password"
              value={settings.greynoiseKey}
              onChange={(e) =>
                update(
                  "greynoiseKey",
                  e.target.value
                )
              }
            />

          </div>

          <div className="settings-group">

            <label>
              Hybrid Analysis API Key
            </label>

            <input
              type="password"
              value={settings.hybridAnalysisKey}
              onChange={(e) =>
                update(
                  "hybridAnalysisKey",
                  e.target.value
                )
              }
            />

          </div>

          <div className="settings-group">

            <label>
              Joe Sandbox API Key
            </label>

            <input
              type="password"
              value={settings.joeSandboxKey}
              onChange={(e) =>
                update(
                  "joeSandboxKey",
                  e.target.value
                )
              }
            />

          </div>

          <div className="settings-group">

            <label>
              OpenPhish API Key
            </label>

            <input
              type="password"
              value={settings.openPhishKey}
              onChange={(e) =>
                update(
                  "openPhishKey",
                  e.target.value
                )
              }
            />

          </div>

          <div className="settings-group">

            <label>
              PhishTank API Key
            </label>

            <input
              type="password"
              value={settings.phishTankKey}
              onChange={(e) =>
                update(
                  "phishTankKey",
                  e.target.value
                )
              }
            />

          </div>

          <div className="settings-group">

            <label>
              Threat Intel Sync Interval (minutes)
            </label>

            <input
              type="number"
              value={settings.syncInterval}
              onChange={(e) =>
                update(
                  "syncInterval",
                  e.target.value
                )
              }
            />

          </div>

        </div>

      </div>

    </div>

  );

}

export default Settings;
