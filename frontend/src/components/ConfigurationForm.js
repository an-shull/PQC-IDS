import React, { useState } from "react";
import API from "../services/api";

function ConfigurationForm() {
  const [email, setEmail] = useState("");
  const [threshold, setThreshold] = useState(1500);
  const [saved, setSaved] = useState(false);
  const [error, setError] = useState(null);

  // Note: the backend has no /update-config endpoint yet.
  // Settings are stored in localStorage until the backend exposes a config route.
  const handleSubmit = async (e) => {
    e.preventDefault();
    try {
      // Persist locally; swap for API.post("/config", payload) once backend route is added
      localStorage.setItem("nids_config", JSON.stringify({ email, threshold }));
      setSaved(true);
      setError(null);
      setTimeout(() => setSaved(false), 3000);
    } catch (err) {
      console.error("Error saving configuration:", err);
      setError("Failed to save settings.");
    }
  };

  return (
    <form className="config-form" onSubmit={handleSubmit}>
      <h2>System Configuration</h2>
      {saved && <p style={{ color: "green" }}>Settings saved successfully!</p>}
      {error && <p style={{ color: "red" }}>{error}</p>}
      <label>
        Alert Email:
        <input
          type="email"
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          required
        />
      </label>
      <label>
        Packet Size Threshold (bytes):
        <input
          type="number"
          value={threshold}
          onChange={(e) => setThreshold(Number(e.target.value))}
        />
      </label>
      <button type="submit">Save Settings</button>
    </form>
  );
}

export default ConfigurationForm;
