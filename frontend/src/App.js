import React, { useState } from "react";

// Change this URL after deploying backend to Render
const API_URL = "https://network-ids-dari.onrender.com/";

export default function App() {
  const [pcapData, setPcapData] = useState(null);
  const [nmapData, setNmapData] = useState(null);
  const [loading, setLoading] = useState(false);

  const handlePcapUpload = async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    setLoading(true);
    const formData = new FormData();
    formData.append("file", file);

    const res = await fetch(`${API_URL}/analyze-pcap`, { method: "POST", body: formData });
    setPcapData(await res.json());
    setLoading(false);
  };

  const handleNmapUpload = async (e) => {
    const file = e.target.files[0];
    if (!file) return;
    setLoading(true);
    const formData = new FormData();
    formData.append("file", file);

    const res = await fetch(`${API_URL}/analyze-nmap`, { method: "POST", body: formData });
    setNmapData(await res.json());
    setLoading(false);
  };

  return (
    <div style={{ fontFamily: "Arial, sans-serif", maxWidth: "900px", margin: "30px auto", padding: "20px" }}>
      <h1>Project 8: Network Traffic Analysis & IDS Lab (Semester III)</h1>
      <p style={{ color: "#555" }}>Baseline Traffic Profiling, Attack-Surface Analysis & Risk Planning</p>
      <hr />

      {/* SECTION 1: BASELINE TRAFFIC */}
      <div style={{ background: "#f4f6f8", padding: "20px", borderRadius: "8px", marginBottom: "20px" }}>
        <h2>1. Normal Traffic Baseline (Wireshark .pcapng)</h2>
        <input type="file" accept=".pcap,.pcapng" onChange={handlePcapUpload} />
        {loading && <p>Analyzing packets...</p>}

        {pcapData && (
          <div style={{ marginTop: "15px" }}>
            <p><strong>File:</strong> {pcapData.filename} | <strong>Total Packets:</strong> {pcapData.total_packets}</p>
            <h3>Protocol Breakdown:</h3>
            <ul>
              {Object.entries(pcapData.protocols).map(([proto, count]) => (
                <li key={proto}><strong>{proto}:</strong> {count} packets</li>
              ))}
            </ul>
            <h3>Detected Communication Paths:</h3>
            <ul>
              {pcapData.communication_paths.map((path, idx) => (
                <li key={idx}>{path}</li>
              ))}
            </ul>
          </div>
        )}
      </div>

      {/* SECTION 2: ATTACK SURFACE & THREAT MODELING */}
      <div style={{ background: "#f4f6f8", padding: "20px", borderRadius: "8px", marginBottom: "20px" }}>
        <h2>2. Attack-Surface Analysis & Threat Modeling (Nmap .xml)</h2>
        <input type="file" accept=".xml" onChange={handleNmapUpload} />

        {nmapData && (
          <table border="1" cellPadding="10" style={{ width: "100%", marginTop: "15px", borderCollapse: "collapse", background: "#fff" }}>
            <thead>
              <tr style={{ background: "#222", color: "#fff" }}>
                <th>Open Port</th>
                <th>Service</th>
                <th>Version</th>
                <th>Encryption</th>
                <th>Identified Threat</th>
              </tr>
            </thead>
            <tbody>
              {nmapData.open_ports.map((row, idx) => (
                <tr key={idx}>
                  <td>{row.port}</td>
                  <td>{row.service}</td>
                  <td>{row.version}</td>
                  <td>{row.encrypted}</td>
                  <td>{row.threat}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {/* SECTION 3: RISK ASSESSMENT & CONTROL PLAN */}
      <div style={{ background: "#f4f6f8", padding: "20px", borderRadius: "8px" }}>
        <h2>3. Risk Assessment & Semester IV Detection Plan</h2>
        <table border="1" cellPadding="10" style={{ width: "100%", borderCollapse: "collapse", background: "#fff" }}>
          <thead>
            <tr style={{ background: "#222", color: "#fff" }}>
              <th>Threat</th>
              <th>Risk Level</th>
              <th>Detection Requirement (IDS Rule)</th>
              <th>Planned Security Control</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td>Port Scanning</td>
              <td>Medium</td>
              <td>Alert if &gt;15 SYN packets in 5 sec</td>
              <td>Enable UFW Firewall & Snort IDS</td>
            </tr>
            <tr>
              <td>HTTP Cleartext Sniffing</td>
              <td>High</td>
              <td>Alert on HTTP POST / plaintext traffic</td>
              <td>Migrate port 8080 to HTTPS (TLS)</td>
            </tr>
            <tr>
              <td>SSH Brute-Force</td>
              <td>High</td>
              <td>Alert if &gt;5 failed SSH logins in 60 sec</td>
              <td>Disable password login; use SSH keys</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  );
}
