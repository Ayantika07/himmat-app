import { useState, useEffect, useRef } from "react";
 
// ─── ANALYZER UTILS ────────────────────────────────────────────────────────
const THREAT_KEYWORDS = {
  abusive: {
    weight: 2,
    patterns: [/\b(idiot|stupid|fool|moron|bitch|bastard|whore|slut|retard|loser|ugly|fat|pig|cow|dumb|trash|garbage|filth|scum|vermin)\b/gi]
  },
  threats: {
    weight: 4,
    patterns: [/\b(kill|murder|hurt|harm|beat|destroy|finish|end you|make you pay|suffer|regret|attack|stab|shoot|rape|torture)\b/gi,
      /i('ll| will| am going to| gonna).{0,20}(kill|hurt|destroy|harm|attack|beat)/gi]
  },
  harassment: {
    weight: 3,
    patterns: [/\b(stalk|follow you|watching you|know where you live|know your address|can't escape|won't leave you alone|constantly|every day|non-stop)\b/gi]
  },
  blackmail: {
    weight: 5,
    patterns: [/\b(leak|expose|share your|send your|post your|spread|reveal|tell everyone|show people).{0,30}(photo|video|pic|image|secret|info|number)\b/gi,
      /\b(pay|money|or else|otherwise I will|unless you)\b/gi]
  },
  coercion: {
    weight: 3,
    patterns: [/\b(do it or|comply|obey|you must|you have to|no choice|forced|make you|you will|demand)\b/gi]
  }
};
 
function analyzeMessage(text) {
  if (!text || text.trim().length < 2) return null;
  const lower = text.toLowerCase();
  let totalScore = 0;
  const detectedCategories = [];
 
  for (const [cat, { weight, patterns }] of Object.entries(THREAT_KEYWORDS)) {
    let catHits = 0;
    for (const pattern of patterns) {
      const matches = lower.match(pattern);
      if (matches) catHits += matches.length;
    }
    if (catHits > 0) {
      totalScore += catHits * weight;
      detectedCategories.push({ name: cat, hits: catHits });
    }
  }
 
  let classification, confidence, explanation;
 
  if (totalScore === 0) {
    classification = "SAFE";
    confidence = 97;
    explanation = "No harmful patterns detected. Message appears safe.";
  } else if (totalScore <= 3) {
    classification = "SUSPICIOUS";
    confidence = Math.min(55 + totalScore * 8, 85);
    explanation = `Suspicious language detected (${detectedCategories.map(c => c.name).join(", ")}). Monitor closely.`;
  } else {
    classification = "DANGEROUS";
    confidence = Math.min(70 + totalScore * 3, 99);
    explanation = `High-risk content detected: ${detectedCategories.map(c => c.name).join(", ")}. Immediate action advised.`;
  }
 
  return { classification, confidence: Math.round(confidence), explanation, categories: detectedCategories, score: totalScore };
}
 
// ─── TOAST ─────────────────────────────────────────────────────────────────
function Toast({ toasts, remove }) {
  return (
    <div style={{ position: "fixed", bottom: 24, right: 24, zIndex: 9999, display: "flex", flexDirection: "column", gap: 10 }}>
      {toasts.map(t => (
        <div key={t.id} onClick={() => remove(t.id)} style={{
          background: t.type === "success" ? "#1a3a2a" : t.type === "error" ? "#3a1a1a" : "#1a2a3a",
          border: `1px solid ${t.type === "success" ? "#2d6a4f" : t.type === "error" ? "#6a2d2d" : "#2d4a6a"}`,
          color: t.type === "success" ? "#52b788" : t.type === "error" ? "#e07a5f" : "#74b3ce",
          padding: "10px 16px", borderRadius: 10, fontSize: 13, cursor: "pointer",
          maxWidth: 300, boxShadow: "0 4px 20px rgba(0,0,0,0.4)",
          animation: "slideIn 0.3s ease"
        }}>
          {t.msg}
        </div>
      ))}
    </div>
  );
}
 
// ─── DANGER MODAL ──────────────────────────────────────────────────────────
function DangerModal({ result, msg, onClose }) {
  if (!result || result.classification !== "DANGEROUS") return null;
  return (
    <div style={{
      position: "fixed", inset: 0, zIndex: 9998,
      background: "rgba(0,0,0,0.75)", display: "flex", alignItems: "center", justifyContent: "center",
      backdropFilter: "blur(6px)"
    }}>
      <div style={{
        background: "linear-gradient(135deg, #1a0a0a 0%, #2d0808 100%)",
        border: "1px solid #8b0000", borderRadius: 16, padding: "28px 32px", maxWidth: 440, width: "90%",
        boxShadow: "0 0 40px rgba(180,0,0,0.3)"
      }}>
        <div style={{ fontSize: 32, marginBottom: 8 }}>🚨</div>
        <div style={{ fontSize: 18, fontWeight: 700, color: "#ff4444", marginBottom: 8, fontFamily: "'Playfair Display', serif" }}>
          DANGEROUS MESSAGE DETECTED
        </div>
        <div style={{ fontSize: 13, color: "#ccc", lineHeight: 1.7, marginBottom: 16 }}>
          {result.explanation}<br />
          <span style={{ color: "#ff6666" }}>Confidence: {result.confidence}%</span>
        </div>
        <div style={{ fontSize: 12, color: "#aaa", background: "rgba(255,0,0,0.07)", borderRadius: 8, padding: "10px 14px", marginBottom: 20, fontStyle: "italic", borderLeft: "3px solid #8b0000" }}>
          "{msg.slice(0, 120)}{msg.length > 120 ? "…" : ""}"
        </div>
        <div style={{ fontSize: 13, color: "#f88", marginBottom: 16 }}>
          ⚡ Recommended Actions:<br />
          • Block sender immediately<br />
          • Report to platform<br />
          • Save as evidence<br />
          • Contact Cyber Crime: <strong>1930</strong>
        </div>
        <button onClick={onClose} style={{
          width: "100%", padding: "10px", background: "#8b0000", border: "none",
          borderRadius: 8, color: "#fff", fontSize: 13, fontWeight: 600, cursor: "pointer"
        }}>Understood — Dismiss</button>
      </div>
    </div>
  );
}
 
// ─── LOGIN PAGE ────────────────────────────────────────────────────────────
function LoginPage({ onLogin }) {
  const [form, setForm] = useState({ name: "", email: "", password: "" });
  const [err, setErr] = useState("");
 
  const handle = () => {
    if (!form.name.trim()) return setErr("Name is required.");
    if (!/^[a-zA-Z0-9._%+-]+@gmail\.com$/.test(form.email)) return setErr("Enter a valid Gmail address.");
    if (form.password.length < 6) return setErr("Password must be at least 6 characters.");
    const user = { name: form.name, email: form.email };
    localStorage.setItem("himmat_user", JSON.stringify(user));
    onLogin(user);
  };
 
  const inp = (field) => ({
    value: form[field],
    onChange: e => { setForm(p => ({ ...p, [field]: e.target.value })); setErr(""); },
    style: {
      width: "100%", padding: "11px 14px", background: "rgba(255,255,255,0.06)",
      border: "1px solid rgba(255,255,255,0.12)", borderRadius: 10, color: "#eee",
      fontSize: 14, outline: "none", boxSizing: "border-box"
    }
  });
 
  return (
    <div style={{
      minHeight: "100vh", background: "linear-gradient(135deg, #0a0a1a 0%, #0d1b2a 50%, #0a1a0d 100%)",
      display: "flex", alignItems: "center", justifyContent: "center", fontFamily: "'DM Sans', sans-serif"
    }}>
      <div style={{
        background: "rgba(255,255,255,0.04)", backdropFilter: "blur(20px)",
        border: "1px solid rgba(255,255,255,0.1)", borderRadius: 20, padding: "40px 36px",
        width: "100%", maxWidth: 400, boxShadow: "0 20px 60px rgba(0,0,0,0.5)"
      }}>
        <div style={{ textAlign: "center", marginBottom: 28 }}>
          <div style={{ fontSize: 36, marginBottom: 6 }}>🛡️</div>
          <div style={{ fontSize: 26, fontWeight: 800, color: "#fff", fontFamily: "'Playfair Display', serif", letterSpacing: "-0.5px" }}>
            HIMMAT
          </div>
          <div style={{ fontSize: 12, color: "#8ab4cc", marginTop: 4, letterSpacing: "0.5px" }}>
            AI POWERED CHAT DETECTION PLATFORM
          </div>
        </div>
 
        <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          <div>
            <label style={{ fontSize: 12, color: "#8ab4cc", display: "block", marginBottom: 5 }}>FULL NAME</label>
            <input {...inp("name")} placeholder="Your name" type="text" />
          </div>
          <div>
            <label style={{ fontSize: 12, color: "#8ab4cc", display: "block", marginBottom: 5 }}>GMAIL ADDRESS</label>
            <input {...inp("email")} placeholder="you@gmail.com" type="email" />
          </div>
          <div>
            <label style={{ fontSize: 12, color: "#8ab4cc", display: "block", marginBottom: 5 }}>PASSWORD</label>
            <input {...inp("password")} placeholder="Min. 6 characters" type="password" />
          </div>
          {err && <div style={{ fontSize: 12, color: "#e07a5f", background: "rgba(180,40,40,0.1)", padding: "8px 12px", borderRadius: 8 }}>{err}</div>}
          <button onClick={handle} style={{
            width: "100%", padding: "12px", background: "linear-gradient(135deg, #1a6b3a, #0d4a2a)",
            border: "1px solid #2d8a50", borderRadius: 10, color: "#fff", fontSize: 14,
            fontWeight: 700, cursor: "pointer", letterSpacing: "0.5px", marginTop: 4
          }}>
            ENTER HIMMAT →
          </button>
        </div>
 
        <div style={{ textAlign: "center", marginTop: 20, fontSize: 11, color: "#556" }}>
          🔒 Your data stays local. No server communication.
        </div>
      </div>
    </div>
  );
}
 
// ─── NAV ───────────────────────────────────────────────────────────────────
function Nav({ user, page, setPage, onLogout }) {
  const tabs = [
    { id: "analyze", label: "🔍 Analyze" },
    { id: "evidence", label: "🗂️ Evidence" },
    { id: "help", label: "🆘 Help" },
    { id: "safety", label: "🌸 Safety" },
  ];
  return (
    <div style={{
      background: "rgba(10,15,25,0.9)", backdropFilter: "blur(20px)",
      borderBottom: "1px solid rgba(255,255,255,0.08)", padding: "0 20px",
      display: "flex", alignItems: "center", gap: 8, position: "sticky", top: 0, zIndex: 100,
      flexWrap: "wrap", minHeight: 56
    }}>
      <div style={{ fontFamily: "'Playfair Display', serif", fontSize: 18, fontWeight: 800, color: "#fff", marginRight: 12 }}>
        🛡️ HIMMAT
      </div>
      <div style={{ fontSize: 10, color: "#4a8a6a", letterSpacing: "0.3px", marginRight: "auto" }}>
        AI CHAT DETECTION
      </div>
      <div style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
        {tabs.map(t => (
          <button key={t.id} onClick={() => setPage(t.id)} style={{
            padding: "6px 12px", borderRadius: 8, border: "none", fontSize: 12, cursor: "pointer",
            background: page === t.id ? "rgba(45,140,80,0.25)" : "transparent",
            color: page === t.id ? "#52b788" : "#888",
            fontWeight: page === t.id ? 600 : 400, transition: "all 0.2s"
          }}>{t.label}</button>
        ))}
      </div>
      <div style={{ display: "flex", alignItems: "center", gap: 8, marginLeft: 8 }}>
        <span style={{ fontSize: 12, color: "#666" }}>👤 {user.name}</span>
        <button onClick={onLogout} style={{
          padding: "6px 12px", background: "rgba(180,40,40,0.15)", border: "1px solid rgba(180,40,40,0.3)",
          borderRadius: 8, color: "#e07a5f", fontSize: 12, cursor: "pointer"
        }}>Logout</button>
      </div>
    </div>
  );
}
 
// ─── ANALYZE PAGE ──────────────────────────────────────────────────────────
function AnalyzePage({ evidence, setEvidence, addToast, setDangerResult }) {
  const [msg, setMsg] = useState("");
  const [sender, setSender] = useState("");
  const [senderId, setSenderId] = useState("");
  const [platform, setPlatform] = useState("WhatsApp");
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
 
  const PLATFORMS = ["WhatsApp", "Instagram", "Telegram", "Facebook", "Twitter/X", "Snapchat", "Other"];
 
  const analyze = () => {
    if (!msg.trim()) return addToast("Please enter a message to analyze.", "error");
    setLoading(true);
    setTimeout(() => {
      const r = analyzeMessage(msg);
      setResult(r);
      setLoading(false);
      if (r.classification === "DANGEROUS") setDangerResult({ result: r, msg });
    }, 600);
  };
 
  const saveEvidence = () => {
    if (!result) return;
    const entry = {
      id: Date.now().toString(),
      sender: sender || "Unknown",
      senderId: senderId || "—",
      platform, message: msg,
      classification: result.classification,
      confidence: result.confidence,
      timestamp: new Date().toLocaleString(),
      explanation: result.explanation
    };
    const updated = [entry, ...evidence];
    setEvidence(updated);
    localStorage.setItem("himmat_evidence", JSON.stringify(updated));
    addToast("Evidence saved successfully!", "success");
  };
 
  const badgeStyle = (cls) => ({
    display: "inline-block", padding: "3px 12px", borderRadius: 20, fontSize: 12, fontWeight: 700,
    ...(cls === "SAFE" ? { background: "rgba(82,183,136,0.15)", color: "#52b788", border: "1px solid #2d6a4f" }
      : cls === "SUSPICIOUS" ? { background: "rgba(243,188,90,0.15)", color: "#f3bc5a", border: "1px solid #7a5a1a" }
      : { background: "rgba(220,80,80,0.15)", color: "#ff6666", border: "1px solid #8b0000" })
  });
 
  return (
    <div style={{ maxWidth: 700, margin: "0 auto", padding: "24px 16px" }}>
      <div style={{ marginBottom: 8 }}>
        <div style={{ fontSize: 22, fontWeight: 700, color: "#fff", fontFamily: "'Playfair Display', serif" }}>Message Analysis</div>
        <div style={{ fontSize: 13, color: "#666", marginTop: 2 }}>Paste a message to detect threats, harassment, or abuse.</div>
      </div>
 
      <div style={{ background: "rgba(255,255,255,0.04)", borderRadius: 16, border: "1px solid rgba(255,255,255,0.08)", padding: "20px", marginTop: 16 }}>
        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 12, marginBottom: 12 }}>
          <div>
            <label style={lbl}>Sender Name (optional)</label>
            <input value={sender} onChange={e => setSender(e.target.value)} placeholder="John Doe" style={inputStyle} />
          </div>
          <div>
            <label style={lbl}>Platform</label>
            <select value={platform} onChange={e => setPlatform(e.target.value)} style={inputStyle}>
              {PLATFORMS.map(p => <option key={p} value={p}>{p}</option>)}
            </select>
          </div>
        </div>
        {sender && (
          <div style={{ marginBottom: 12 }}>
            <label style={lbl}>Sender ID / Username</label>
            <input value={senderId} onChange={e => setSenderId(e.target.value)} placeholder="@username or phone" style={inputStyle} />
          </div>
        )}
        <div style={{ marginBottom: 16 }}>
          <label style={lbl}>Message Text <span style={{ color: "#e07a5f" }}>*</span></label>
          <textarea value={msg} onChange={e => setMsg(e.target.value)}
            placeholder="Paste the suspicious message here…"
            rows={5} style={{ ...inputStyle, resize: "vertical", lineHeight: 1.6 }} />
        </div>
        <button onClick={analyze} disabled={loading} style={{
          padding: "11px 28px", background: "linear-gradient(135deg, #1a6b3a, #0d4a2a)",
          border: "1px solid #2d8a50", borderRadius: 10, color: "#fff", fontSize: 13,
          fontWeight: 700, cursor: loading ? "wait" : "pointer", letterSpacing: "0.5px"
        }}>
          {loading ? "Analyzing…" : "🔍 Analyze Message"}
        </button>
      </div>
 
      {result && (
        <div style={{
          background: "rgba(255,255,255,0.04)", borderRadius: 16, border: "1px solid rgba(255,255,255,0.08)",
          padding: "20px", marginTop: 16, animation: "fadeIn 0.4s ease"
        }}>
          <div style={{ display: "flex", alignItems: "center", gap: 12, marginBottom: 14 }}>
            <span style={badgeStyle(result.classification)}>{result.classification}</span>
            <span style={{ fontSize: 13, color: "#888" }}>Confidence: <strong style={{ color: "#eee" }}>{result.confidence}%</strong></span>
          </div>
 
          <div style={{ fontSize: 13, color: "#bbb", lineHeight: 1.7, marginBottom: 14 }}>{result.explanation}</div>
 
          {result.categories.length > 0 && (
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 14 }}>
              {result.categories.map(c => (
                <span key={c.name} style={{
                  fontSize: 11, padding: "2px 10px", borderRadius: 20,
                  background: "rgba(220,80,80,0.1)", border: "1px solid rgba(220,80,80,0.2)", color: "#ff8888"
                }}>{c.name}</span>
              ))}
            </div>
          )}
 
          <div style={{ fontSize: 13, color: "#8ab4cc", marginBottom: 14, fontWeight: 600 }}>
            {result.classification === "SAFE" ? "✅ No action required." :
              result.classification === "SUSPICIOUS" ? "⚠️ Suggested: Mute sender · Monitor conversation" :
                "🚨 Suggested: Block sender · Report to platform · Save evidence · Call 1930"}
          </div>
 
          {result.classification !== "SAFE" && (
            <button onClick={saveEvidence} style={{
              padding: "8px 18px", background: "rgba(45,106,79,0.2)", border: "1px solid #2d6a4f",
              borderRadius: 8, color: "#52b788", fontSize: 13, cursor: "pointer", fontWeight: 600
            }}>💾 Save as Evidence</button>
          )}
        </div>
      )}
    </div>
  );
}
 
const lbl = { fontSize: 12, color: "#7a9aaa", display: "block", marginBottom: 5 };
const inputStyle = {
  width: "100%", padding: "10px 13px", background: "rgba(255,255,255,0.05)",
  border: "1px solid rgba(255,255,255,0.1)", borderRadius: 9, color: "#eee",
  fontSize: 13, outline: "none", boxSizing: "border-box"
};
 
// ─── EVIDENCE PAGE ─────────────────────────────────────────────────────────
function EvidencePage({ evidence, setEvidence, addToast }) {
  const deleteOne = (id) => {
    const updated = evidence.filter(e => e.id !== id);
    setEvidence(updated);
    localStorage.setItem("himmat_evidence", JSON.stringify(updated));
    addToast("Record deleted.", "info");
  };
  const clearAll = () => {
    setEvidence([]);
    localStorage.removeItem("himmat_evidence");
    addToast("All evidence cleared.", "info");
  };
 
  const stats = {
    total: evidence.length,
    dangerous: evidence.filter(e => e.classification === "DANGEROUS").length,
    suspicious: evidence.filter(e => e.classification === "SUSPICIOUS").length,
    safe: evidence.filter(e => e.classification === "SAFE").length,
  };
 
  const clsBorder = (c) => c === "DANGEROUS" ? "#8b0000" : c === "SUSPICIOUS" ? "#7a5a1a" : "#2d6a4f";
  const clsColor = (c) => c === "DANGEROUS" ? "#ff6666" : c === "SUSPICIOUS" ? "#f3bc5a" : "#52b788";
 
  return (
    <div style={{ maxWidth: 800, margin: "0 auto", padding: "24px 16px" }}>
      <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 16, flexWrap: "wrap", gap: 8 }}>
        <div>
          <div style={{ fontSize: 22, fontWeight: 700, color: "#fff", fontFamily: "'Playfair Display', serif" }}>Evidence Storage</div>
          <div style={{ fontSize: 13, color: "#666", marginTop: 2 }}>All saved message records</div>
        </div>
        {evidence.length > 0 && (
          <button onClick={clearAll} style={{
            padding: "7px 14px", background: "rgba(180,40,40,0.15)", border: "1px solid rgba(180,40,40,0.3)",
            borderRadius: 8, color: "#e07a5f", fontSize: 12, cursor: "pointer"
          }}>🗑 Clear All</button>
        )}
      </div>
 
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(120px, 1fr))", gap: 10, marginBottom: 20 }}>
        {[["Total", stats.total, "#74b3ce"], ["Dangerous", stats.dangerous, "#ff6666"], ["Suspicious", stats.suspicious, "#f3bc5a"], ["Safe", stats.safe, "#52b788"]].map(([label, val, color]) => (
          <div key={label} style={{
            background: "rgba(255,255,255,0.04)", borderRadius: 12, padding: "14px 16px",
            border: "1px solid rgba(255,255,255,0.07)", textAlign: "center"
          }}>
            <div style={{ fontSize: 22, fontWeight: 800, color }}>{val}</div>
            <div style={{ fontSize: 11, color: "#666", marginTop: 3 }}>{label}</div>
          </div>
        ))}
      </div>
 
      {evidence.length === 0 ? (
        <div style={{ textAlign: "center", color: "#444", fontSize: 14, padding: "60px 0" }}>
          No evidence saved yet.<br />
          <span style={{ fontSize: 12 }}>Analyze a message and save it to see records here.</span>
        </div>
      ) : (
        <div style={{ display: "flex", flexDirection: "column", gap: 12 }}>
          {evidence.map(e => (
            <div key={e.id} style={{
              background: "rgba(255,255,255,0.04)", borderRadius: 14, padding: "16px",
              border: `1px solid ${clsBorder(e.classification)}22`,
              borderLeft: `3px solid ${clsBorder(e.classification)}`
            }}>
              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", flexWrap: "wrap", gap: 8 }}>
                <div>
                  <span style={{ fontSize: 11, fontWeight: 700, color: clsColor(e.classification) }}>{e.classification}</span>
                  <span style={{ fontSize: 11, color: "#555", marginLeft: 10 }}>{e.confidence}% confidence</span>
                </div>
                <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                  <span style={{ fontSize: 11, color: "#444" }}>{e.timestamp}</span>
                  <button onClick={() => deleteOne(e.id)} style={{
                    padding: "3px 10px", background: "rgba(180,40,40,0.15)", border: "1px solid rgba(180,40,40,0.25)",
                    borderRadius: 6, color: "#e07a5f", fontSize: 11, cursor: "pointer"
                  }}>✕</button>
                </div>
              </div>
              <div style={{ fontSize: 13, color: "#ccc", margin: "8px 0", lineHeight: 1.6, fontStyle: "italic" }}>
                "{e.message.slice(0, 200)}{e.message.length > 200 ? "…" : ""}"
              </div>
              <div style={{ display: "flex", gap: 12, flexWrap: "wrap", fontSize: 11, color: "#666" }}>
                <span>👤 {e.sender}</span>
                <span>🆔 {e.senderId}</span>
                <span>📱 {e.platform}</span>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
 
// ─── HELP PAGE ─────────────────────────────────────────────────────────────
const COMPLAINT_TEMPLATE = `TO,
The Cyber Crime Cell,
[Your City Police Station]
 
Subject: Complaint regarding online harassment/threats
 
Respected Sir/Madam,
 
I, [Your Name], am filing this complaint against an individual who has been sending me threatening and abusive messages online.
 
Platform: [Platform Name]
Sender's Username/ID: [Sender Details]
Date and Time of Incidents: [Date/Time]
 
I have attached/saved evidence of the following messages:
[Describe the messages briefly]
 
The messages contain [threats/blackmail/abusive language/harassment] and I fear for my safety.
 
I request immediate action against the individual.
 
Yours sincerely,
[Your Name]
[Your Contact Number]
[Your Email]
[Date]`;
 
function HelpPage({ addToast }) {
  const [copied, setCopied] = useState(false);
  const copy = () => {
    navigator.clipboard?.writeText(COMPLAINT_TEMPLATE).then(() => {
      setCopied(true);
      addToast("Template copied!", "success");
      setTimeout(() => setCopied(false), 2000);
    });
  };
 
  const card = (icon, title, content) => (
    <div style={{
      background: "rgba(255,255,255,0.04)", borderRadius: 14, padding: "18px",
      border: "1px solid rgba(255,255,255,0.08)"
    }}>
      <div style={{ fontSize: 22, marginBottom: 8 }}>{icon}</div>
      <div style={{ fontSize: 15, fontWeight: 700, color: "#eee", marginBottom: 8, fontFamily: "'Playfair Display', serif" }}>{title}</div>
      <div style={{ fontSize: 13, color: "#999", lineHeight: 1.8 }}>{content}</div>
    </div>
  );
 
  return (
    <div style={{ maxWidth: 800, margin: "0 auto", padding: "24px 16px" }}>
      <div style={{ fontSize: 22, fontWeight: 700, color: "#fff", fontFamily: "'Playfair Display', serif", marginBottom: 4 }}>Help & Resources</div>
      <div style={{ fontSize: 13, color: "#666", marginBottom: 20 }}>Emergency contacts, legal resources, and complaint guidance.</div>
 
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: 14, marginBottom: 24 }}>
        {card("📞", "Cyber Crime Helpline",
          <>Dial <strong style={{ color: "#52b788", fontSize: 15 }}>1930</strong> for National Cyber Crime Helpline (India).<br />Available 24×7. Free to call from any network.</>
        )}
        {card("🌐", "Official Portal",
          <><a href="https://cybercrime.gov.in" target="_blank" rel="noreferrer" style={{ color: "#74b3ce" }}>cybercrime.gov.in</a><br />File online complaints, track status, and access resources.</>
        )}
        {card("🚔", "Police Emergency", "Dial 100 for Police Emergency\nDial 112 for National Emergency Number\nVisit your nearest police station for FIR.")}
        {card("📋", "Women Helpline", "Dial 1091 for Women Helpline\nDial 181 for Women in Distress\nDial 1800-111-565 for NCW Helpline")}
      </div>
 
      <div style={{ background: "rgba(255,255,255,0.04)", borderRadius: 14, border: "1px solid rgba(255,255,255,0.08)", padding: "20px", marginBottom: 20 }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 14, flexWrap: "wrap", gap: 8 }}>
          <div style={{ fontSize: 15, fontWeight: 700, color: "#eee", fontFamily: "'Playfair Display', serif" }}>📋 Pre-Written Complaint Template</div>
          <button onClick={copy} style={{
            padding: "7px 14px", background: copied ? "rgba(45,106,79,0.3)" : "rgba(255,255,255,0.07)",
            border: `1px solid ${copied ? "#2d6a4f" : "rgba(255,255,255,0.1)"}`,
            borderRadius: 8, color: copied ? "#52b788" : "#bbb", fontSize: 12, cursor: "pointer"
          }}>{copied ? "✓ Copied!" : "📋 Copy Template"}</button>
        </div>
        <pre style={{
          fontSize: 12, color: "#888", lineHeight: 1.8, whiteSpace: "pre-wrap",
          background: "rgba(0,0,0,0.2)", padding: "14px", borderRadius: 10, maxHeight: 200, overflow: "auto"
        }}>{COMPLAINT_TEMPLATE}</pre>
      </div>
 
      <div style={{ background: "rgba(255,255,255,0.04)", borderRadius: 14, border: "1px solid rgba(255,255,255,0.08)", padding: "18px" }}>
        <div style={{ fontSize: 15, fontWeight: 700, color: "#eee", fontFamily: "'Playfair Display', serif", marginBottom: 12 }}>🗑 Remove Unauthorized Content</div>
        <div style={{ display: "flex", flexDirection: "column", gap: 8, fontSize: 13 }}>
          {[
            ["Instagram", "https://help.instagram.com/", "#E1306C"],
            ["Facebook", "https://www.facebook.com/help/", "#1877F2"],
            ["Twitter/X", "https://help.twitter.com/", "#1DA1F2"],
            ["WhatsApp", "https://www.whatsapp.com/contact/", "#25D366"],
          ].map(([name, url, color]) => (
            <a key={name} href={url} target="_blank" rel="noreferrer" style={{
              display: "flex", alignItems: "center", gap: 8, color: "#bbb", textDecoration: "none",
              padding: "8px 12px", background: "rgba(255,255,255,0.03)", borderRadius: 8,
              border: "1px solid rgba(255,255,255,0.06)"
            }}>
              <span style={{ width: 8, height: 8, borderRadius: "50%", background: color, display: "inline-block" }} />
              {name} Content Removal Help
            </a>
          ))}
        </div>
      </div>
    </div>
  );
}
 
// ─── SAFETY PAGE ───────────────────────────────────────────────────────────
function SafetyPage() {
  const tips = [
    { icon: "🔒", title: "Protect Your Privacy", body: "Keep your location, workplace, and daily routines private. Avoid sharing personal details with strangers online." },
    { icon: "📵", title: "Trust Your Instincts", body: "If a conversation makes you uncomfortable, it's okay to block and report without explanation. Your safety comes first." },
    { icon: "🗂️", title: "Document Everything", body: "Save screenshots of threatening messages with timestamps. Evidence is crucial for legal action." },
    { icon: "👥", title: "Inform Trusted People", body: "Tell a trusted friend, family member, or colleague about harassment. Don't face it alone." },
    { icon: "🚫", title: "Don't Engage with Abusers", body: "Responding to harassers can escalate situations. Block and report rather than engaging in arguments." },
    { icon: "🔐", title: "Secure Your Accounts", body: "Use strong, unique passwords and enable two-factor authentication on all your accounts." },
    { icon: "📲", title: "Privacy Settings", body: "Regularly review privacy settings on all social platforms. Limit who can find, message, or view your content." },
    { icon: "⚖️", title: "Know Your Rights", body: "Online harassment is a crime under India's IT Act. You have the right to file complaints and seek legal protection." },
  ];
 
  return (
    <div style={{ maxWidth: 800, margin: "0 auto", padding: "24px 16px" }}>
      <div style={{ fontSize: 22, fontWeight: 700, color: "#fff", fontFamily: "'Playfair Display', serif", marginBottom: 4 }}>Women Safety</div>
      <div style={{ fontSize: 13, color: "#666", marginBottom: 20 }}>Awareness, safety tips, and guidance for online safety.</div>
 
      <div style={{
        background: "linear-gradient(135deg, rgba(82,183,136,0.1), rgba(116,179,206,0.1))",
        border: "1px solid rgba(82,183,136,0.2)", borderRadius: 14, padding: "20px", marginBottom: 20
      }}>
        <div style={{ fontSize: 15, fontWeight: 700, color: "#52b788", marginBottom: 8, fontFamily: "'Playfair Display', serif" }}>
          🌸 You Are Not Alone
        </div>
        <div style={{ fontSize: 13, color: "#aaa", lineHeight: 1.8 }}>
          Online harassment and abuse are serious issues affecting millions of women. HIMMAT is here to help you detect, document, and take action against harmful messages. Remember — speaking up is strength, and help is always available.
        </div>
      </div>
 
      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: 14 }}>
        {tips.map(t => (
          <div key={t.title} style={{
            background: "rgba(255,255,255,0.04)", borderRadius: 14, padding: "18px",
            border: "1px solid rgba(255,255,255,0.07)",
            transition: "border-color 0.2s"
          }}>
            <div style={{ fontSize: 20, marginBottom: 8 }}>{t.icon}</div>
            <div style={{ fontSize: 14, fontWeight: 700, color: "#ddd", marginBottom: 6 }}>{t.title}</div>
            <div style={{ fontSize: 12, color: "#888", lineHeight: 1.7 }}>{t.body}</div>
          </div>
        ))}
      </div>
 
      <div style={{
        background: "rgba(180,40,40,0.08)", border: "1px solid rgba(180,40,40,0.2)",
        borderRadius: 14, padding: "18px", marginTop: 20, textAlign: "center"
      }}>
        <div style={{ fontSize: 14, fontWeight: 700, color: "#ff8888", marginBottom: 6 }}>🚨 In Immediate Danger?</div>
        <div style={{ fontSize: 13, color: "#aaa" }}>
          Call <strong style={{ color: "#fff" }}>112</strong> (National Emergency) or <strong style={{ color: "#fff" }}>100</strong> (Police) immediately.
          Do not hesitate to seek help.
        </div>
      </div>
    </div>
  );
}
 
// ─── APP ROOT ──────────────────────────────────────────────────────────────
export default function App() {
  const [user, setUser] = useState(null);
  const [page, setPage] = useState("analyze");
  const [evidence, setEvidence] = useState([]);
  const [toasts, setToasts] = useState([]);
  const [dangerResult, setDangerResult] = useState(null);
 
  useEffect(() => {
    const saved = localStorage.getItem("himmat_user");
    if (saved) setUser(JSON.parse(saved));
    const ev = localStorage.getItem("himmat_evidence");
    if (ev) setEvidence(JSON.parse(ev));
  }, []);
 
  const addToast = (msg, type = "info") => {
    const id = Date.now().toString();
    setToasts(p => [...p, { id, msg, type }]);
    setTimeout(() => setToasts(p => p.filter(t => t.id !== id)), 3500);
  };
 
  const handleLogin = (u) => setUser(u);
  const handleLogout = () => {
    localStorage.removeItem("himmat_user");
    setUser(null);
    setPage("analyze");
  };
 
  if (!user) return (
    <>
      <style>{`@import url('https://fonts.googleapis.com/css2?family=Playfair+Display:wght@700;800&family=DM+Sans:wght@400;500;600;700&display=swap');
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { background: #0a0a1a; color: #eee; }
      `}</style>
      <LoginPage onLogin={handleLogin} />
    </>
  );
 
  return (
    <>
      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=Playfair+Display:wght@700;800&family=DM+Sans:wght@400;500;600;700&display=swap');
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { background: #080c12; color: #eee; font-family: 'DM Sans', sans-serif; }
        select option { background: #1a2230; }
        @keyframes slideIn { from { transform: translateX(30px); opacity: 0; } to { transform: translateX(0); opacity: 1; } }
        @keyframes fadeIn { from { opacity: 0; transform: translateY(10px); } to { opacity: 1; transform: translateY(0); } }
        ::-webkit-scrollbar { width: 6px; } ::-webkit-scrollbar-track { background: #111; } ::-webkit-scrollbar-thumb { background: #333; border-radius: 3px; }
        a:hover { opacity: 0.8; }
        button:hover { opacity: 0.88; }
      `}</style>
      <div style={{ minHeight: "100vh", background: "linear-gradient(160deg, #080c12 0%, #0a1018 50%, #080e0b 100%)" }}>
        <Nav user={user} page={page} setPage={setPage} onLogout={handleLogout} />
        {page === "analyze" && <AnalyzePage evidence={evidence} setEvidence={setEvidence} addToast={addToast} setDangerResult={setDangerResult} />}
        {page === "evidence" && <EvidencePage evidence={evidence} setEvidence={setEvidence} addToast={addToast} />}
        {page === "help" && <HelpPage addToast={addToast} />}
        {page === "safety" && <SafetyPage />}
      </div>
      <Toast toasts={toasts} remove={id => setToasts(p => p.filter(t => t.id !== id))} />
      {dangerResult && <DangerModal result={dangerResult.result} msg={dangerResult.msg} onClose={() => setDangerResult(null)} />}
    </>
  );
}