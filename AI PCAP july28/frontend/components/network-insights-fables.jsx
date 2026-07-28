import { useState, useEffect, useRef, useMemo, createContext, useContext } from "react";

// ============================================================================
// ENHANCEMENT: Theme system — light + dark NOC themes driven by a token set.
// Every neutral color in the app now derives from these tokens, enabling the
// dark-mode toggle without touching component structure or data bindings.
// ============================================================================
const THEMES = {
  light: {
    name: "light",
    appBg: "#f3f4f6",
    surface: "#ffffff",
    surfaceAlt: "#f8fafc",
    surfaceInset: "#f1f5f9",
    surfaceInput: "#f9fafb",
    border: "#e5e7eb",
    borderSubtle: "#f1f5f9",
    borderStrong: "#e2e8f0",
    text: "#0f172a",
    textBody: "#1e293b",
    textSub: "#475569",
    textMute: "#64748b",
    textFaint: "#94a3b8",
    textGhost: "#cbd5e1",
    accent: "#4f46e5",
    accentBright: "#6366f1",
    accentSoft: "#eef2ff",
    accentSoftBorder: "#c7d2fe",
    accentText: "#4338ca",
    accentGrad: "linear-gradient(135deg, #6366f1, #7c3aed)",
    navActiveBg: "linear-gradient(135deg, #ede9fe, #e0e7ff)",
    gridLine: "#f1f5f9",
    axis: "#e2e8f0",
    selectedRow: "#eef2ff",
    rowHover: "#f8fafc",
    tooltipBg: "#0f172a",
    tooltipText: "#f1f5f9",
    tooltipBorder: "#1e293b",
    shadowSm: "0 1px 3px rgba(15,23,42,0.06)",
    shadowMd: "0 4px 12px rgba(15,23,42,0.09)",
    shadowLg: "0 8px 24px rgba(15,23,42,0.10), 0 1px 3px rgba(15,23,42,0.06)",
    // ENHANCEMENT: colorblind-safe severity ramp — low is BLUE (not green) so
    // critical/low remain distinguishable under deuteranopia/protanopia.
    sev: { critical: "#dc2626", high: "#ea580c", medium: "#ca8a04", low: "#2563eb" },
    ok: "#16a34a",
    warnSoftBg: "#fef3c7", warnSoftText: "#92400e",
    dangerSoftBg: "#fef2f2", dangerSoftBorder: "#fecaca", dangerText: "#dc2626",
    vlanBadge: "#fb923c",
    srcCol: "#7c3aed",
    dstCol: "#059669",
  },
  dark: {
    name: "dark",
    appBg: "#0b1220",
    surface: "#111a2e",
    surfaceAlt: "#0e1627",
    surfaceInset: "#1a2440",
    surfaceInput: "#0e1627",
    border: "#243252",
    borderSubtle: "#1b2743",
    borderStrong: "#2c3b60",
    text: "#f1f5f9",
    textBody: "#e2e8f0",
    textSub: "#b6c2d9",
    textMute: "#8fa0bd",
    textFaint: "#64748b",
    textGhost: "#475569",
    accent: "#818cf8",
    accentBright: "#818cf8",
    accentSoft: "#1e2a52",
    accentSoftBorder: "#3b4a80",
    accentText: "#a5b4fc",
    accentGrad: "linear-gradient(135deg, #6366f1, #7c3aed)",
    navActiveBg: "linear-gradient(135deg, #1e2a52, #232a56)",
    gridLine: "#1b2743",
    axis: "#2c3b60",
    selectedRow: "#1e2a52",
    rowHover: "#16203a",
    tooltipBg: "#1e293b",
    tooltipText: "#f1f5f9",
    tooltipBorder: "#334155",
    shadowSm: "0 1px 3px rgba(0,0,0,0.4)",
    shadowMd: "0 4px 12px rgba(0,0,0,0.5)",
    shadowLg: "0 8px 24px rgba(0,0,0,0.55), 0 1px 3px rgba(0,0,0,0.4)",
    sev: { critical: "#f87171", high: "#fb923c", medium: "#facc15", low: "#60a5fa" },
    ok: "#4ade80",
    warnSoftBg: "#3a2e10", warnSoftText: "#fcd34d",
    dangerSoftBg: "#2c1519", dangerSoftBorder: "#7f2d3a", dangerText: "#fca5a5",
    vlanBadge: "#ea780c",
    srcCol: "#c4b5fd",
    dstCol: "#6ee7b7",
  },
};

const ThemeContext = createContext(THEMES.light);
const useTheme = () => useContext(ThemeContext);

// ============================================================================
// ENHANCEMENT: Global keyframes + reduced-motion support + themed scrollbars,
// injected once. All micro-animations respect prefers-reduced-motion.
// ============================================================================
const GlobalStyles = ({ dark }) => (
  <style>{`
    @keyframes ni-fadeUp { from { opacity: 0; transform: translateY(6px); } to { opacity: 1; transform: translateY(0); } }
    @keyframes ni-fadeIn { from { opacity: 0; } to { opacity: 1; } }
    @keyframes ni-drawLine { from { stroke-dashoffset: 1; } to { stroke-dashoffset: 0; } }
    @keyframes ni-pulseDot {
      0% { box-shadow: 0 0 0 0 rgba(34,197,94,0.5); }
      70% { box-shadow: 0 0 0 6px rgba(34,197,94,0); }
      100% { box-shadow: 0 0 0 0 rgba(34,197,94,0); }
    }
    @keyframes ni-spin { to { transform: rotate(360deg); } }
    @keyframes ni-shimmer { 0% { background-position: -200px 0; } 100% { background-position: 200px 0; } }
    .ni-tabpane { animation: ni-fadeUp 0.22s ease both; }
    .ni-chart-line { stroke-dasharray: 1; stroke-dashoffset: 1; animation: ni-drawLine 1.1s ease forwards; }
    .ni-chart-area { animation: ni-fadeIn 1.2s ease both; }
    .ni-live-dot { animation: ni-pulseDot 2s ease-out infinite; }
    .ni-spinner { animation: ni-spin 0.7s linear infinite; }
    .ni-fade { animation: ni-fadeIn 0.25s ease both; }
    @media (prefers-reduced-motion: reduce) {
      .ni-tabpane, .ni-chart-line, .ni-chart-area, .ni-live-dot, .ni-fade { animation: none !important; }
      .ni-chart-line { stroke-dashoffset: 0 !important; }
      * { transition-duration: 0.01ms !important; }
    }
    ::-webkit-scrollbar { width: 10px; height: 10px; }
    ::-webkit-scrollbar-track { background: transparent; }
    ::-webkit-scrollbar-thumb { background: ${dark ? "#2c3b60" : "#d3d9e3"}; border-radius: 6px; border: 2px solid ${dark ? "#0b1220" : "#f3f4f6"}; }
    ::-webkit-scrollbar-thumb:hover { background: ${dark ? "#3b4a80" : "#b6c0d0"}; }
    button:focus-visible, input:focus-visible, select:focus-visible {
      outline: 2px solid ${dark ? "#818cf8" : "#6366f1"}; outline-offset: 1px;
    }
  `}</style>
);

// --- Icon helper ---
const Icon = ({ d, size = 18, color = "currentColor" }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d={d} /></svg>
);
const Icons = {
  overview: "M3 12l2-2m0 0l7-7 7 7M5 10v10a1 1 0 001 1h3m10-11l2 2m-2-2v10a1 1 0 01-1 1h-3m-4 0h4",
  packet: "M9 5H7a2 2 0 00-2 2v12a2 2 0 002 2h10a2 2 0 002-2V7a2 2 0 00-2-2h-2M9 5a2 2 0 002 2h2a2 2 0 002-2M9 5a2 2 0 012-2h2a2 2 0 012 2",
  protocol: "M4 6h16M4 12h16M4 18h7",
  anomaly: "M12 9v2m0 4h.01M5.07 19H19a2 2 0 001.75-2.97L13.75 4a2 2 0 00-3.5 0L3.32 16.03A2 2 0 005.07 19z",
  trap: "M19.428 15.428a2 2 0 00-1.022-.547l-2.387-.477a6 6 0 00-3.86.517l-.318.158a6 6 0 01-3.86.517L6.05 15.21a2 2 0 00-1.806.547M8 4h8l-1 1v5.172a2 2 0 00.586 1.414l5 5c1.26 1.26.367 3.414-1.415 3.414H4.828c-1.782 0-2.674-2.154-1.414-3.414l5-5A2 2 0 009 10.172V5L8 4z",
  terminal: "M4 17l6-6-6-6M12 19h8",
  newCapture: "M12 4v16m8-8H4",
  ai: "M9.663 17h4.673M12 3v1m6.364 1.636l-.707.707M21 12h-1M4 12H3m3.343-5.657l-.707-.707m2.828 9.9a5 5 0 117.072 0l-.548.547A3.374 3.374 0 0014 18.469V19a2 2 0 11-4 0v-.531c0-.895-.356-1.754-.988-2.386l-.548-.547z",
  upload: "M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-8l-4-4m0 0L8 8m4-4v12",
  download: "M4 16v1a3 3 0 003 3h10a3 3 0 003-3v-1m-4-4l-4 4m0 0l-4-4m4 4V4",
  close: "M6 18L18 6M6 6l12 12",
  // ENHANCEMENT: new icons for dark-mode toggle, minimize, help & shortcuts
  moon: "M21 12.79A9 9 0 1111.21 3 7 7 0 0021 12.79z",
  sun: "M12 3v1m0 16v1m9-9h-1M4 12H3m15.36 6.36l-.7-.7M6.34 6.34l-.7-.7m12.72 0l-.7.7M6.34 17.66l-.7.7M12 8a4 4 0 100 8 4 4 0 000-8z",
  chevronDown: "M6 9l6 6 6-6",
  chevronUp: "M18 15l-6-6-6 6",
  help: "M9.09 9a3 3 0 015.83 1c0 2-3 3-3 3m.08 4h.01M12 21a9 9 0 100-18 9 9 0 000 18z",
};

// ============================================================================
// ENHANCEMENT: Severity glyphs — shape + color double-encoding so severity is
// readable without relying on hue alone (colorblind accessibility).
// critical=◆ diamond, high=▲ triangle, medium=■ square, low=● circle
// ============================================================================
const SeverityGlyph = ({ level, size = 10 }) => {
  const T = useTheme();
  const c = T.sev[level] || T.textFaint;
  const s = size;
  return (
    <svg width={s} height={s} viewBox="0 0 10 10" style={{ flexShrink: 0, display: "block" }} aria-label={level}>
      {level === "critical" && <path d="M5 0.5 L9.5 5 L5 9.5 L0.5 5 Z" fill={c} />}
      {level === "high" && <path d="M5 1 L9.4 9 L0.6 9 Z" fill={c} />}
      {level === "medium" && <rect x="1.2" y="1.2" width="7.6" height="7.6" rx="1" fill={c} />}
      {level === "low" && <circle cx="5" cy="5" r="4.2" fill={c} />}
      {!["critical", "high", "medium", "low"].includes(level) && <circle cx="5" cy="5" r="4.2" fill={c} />}
    </svg>
  );
};

// ENHANCEMENT: hook that flips to true after mount — lets bars/progress fill
// animate from 0 to their target via CSS width transitions.
const useMounted = () => {
  const [mounted, setMounted] = useState(false);
  useEffect(() => {
    const raf = requestAnimationFrame(() => setMounted(true));
    return () => cancelAnimationFrame(raf);
  }, []);
  return mounted;
};

// --- Inline sparkline for KPI cards ---
// ENHANCEMENT: sparkline now draws in on mount and gains a soft area fill.
const Sparkline = ({ data, color, w = 80, h = 24 }) => {
  const max = Math.max(...data);
  const pts = data.map((v, i) => `${(i / (data.length - 1)) * w},${h - (v / max) * h}`).join(" ");
  const area = `0,${h} ${pts} ${w},${h}`;
  return (
    <svg width={w} height={h} viewBox={`0 0 ${w} ${h}`} style={{ marginTop: 6, display: "block" }}>
      <polygon points={area} fill={color} opacity="0.08" className="ni-chart-area" />
      <polyline points={pts} fill="none" stroke={color} strokeWidth="1.5" strokeLinejoin="round" opacity="0.65" pathLength="1" className="ni-chart-line" />
    </svg>
  );
};

// ENHANCEMENT: KPI trend indicator (↑ ↓ →) with directional color.
const TrendArrow = ({ trend }) => {
  const T = useTheme();
  if (!trend) return null;
  const cfg = {
    up: { glyph: "↑", color: T.ok, label: "rising" },
    down: { glyph: "↓", color: T.sev.critical, label: "falling" },
    flat: { glyph: "→", color: T.textFaint, label: "steady" },
  }[trend];
  if (!cfg) return null;
  return (
    <span title={cfg.label} style={{ fontSize: 13, fontWeight: 700, color: cfg.color, marginLeft: 6, fontFamily: "'JetBrains Mono', monospace" }}>{cfg.glyph}</span>
  );
};

// --- KPI Card with optional sparkline ---
const KPICard = ({ value, label, sublabel, color = "#6366f1", sparkData, onClick, trend }) => {
  const T = useTheme();
  const [hovered, setHovered] = useState(false);
  const isText = isNaN(parseFloat(String(value).replace(/[^\d.]/g, ''))) && !String(value).includes("KB");
  return (
    <div
      onClick={onClick}
      onMouseEnter={() => setHovered(true)}
      onMouseLeave={() => setHovered(false)}
      style={{
        background: T.surface,
        borderRadius: 10,
        padding: "14px 18px",
        borderTop: `3px solid ${color}`,
        border: `1px solid ${T.borderSubtle}`,
        borderTopWidth: 3, borderTopColor: color,
        boxShadow: hovered ? T.shadowMd : T.shadowSm,
        transition: "box-shadow 0.2s ease, transform 0.2s ease",
        transform: hovered ? "translateY(-1px)" : "none",
        cursor: onClick ? "pointer" : "default",
      }}
    >
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start" }}>
        <div>
          <div style={{ fontSize: isText ? 22 : 28, fontWeight: 700, color, fontFamily: "'JetBrains Mono', monospace", lineHeight: 1.1, letterSpacing: "-0.02em" }}>
            {value}<TrendArrow trend={trend} />
          </div>
          <div style={{ fontSize: 10, fontWeight: 600, color: T.textMute, letterSpacing: "0.06em", textTransform: "uppercase", marginTop: 4 }}>{label}</div>
          {sublabel && <div style={{ fontSize: 10, color: T.textFaint, marginTop: 2 }}>{sublabel}</div>}
        </div>
        {sparkData && <Sparkline data={sparkData} color={color} />}
      </div>
    </div>
  );
};

// --- Hoverable Card wrapper ---
const Card = ({ children, style = {}, noPad }) => {
  const T = useTheme();
  const [hovered, setHovered] = useState(false);
  return (
    <div
      onMouseEnter={() => setHovered(true)}
      onMouseLeave={() => setHovered(false)}
      style={{
        background: T.surface,
        borderRadius: 10,
        border: `1px solid ${T.borderSubtle}`,
        padding: noPad ? 0 : "16px 20px",
        boxShadow: hovered ? T.shadowMd : T.shadowSm,
        transition: "box-shadow 0.2s ease",
        ...style,
      }}
    >
      {children}
    </div>
  );
};

// --- Section Header ---
const SectionHeader = ({ title, right }) => {
  const T = useTheme();
  return (
    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 12 }}>
      <span style={{ fontSize: 12, fontWeight: 700, color: T.textBody, letterSpacing: "0.04em", textTransform: "uppercase" }}>{title}</span>
      {right && <span style={{ fontSize: 11, color: T.textFaint, fontFamily: "'JetBrains Mono', monospace" }}>{right}</span>}
    </div>
  );
};

// --- Bar Row (top talkers) ---
// ENHANCEMENT: bars animate in from 0, and hover reveals exact value + share %.
const BarRow = ({ label, value, max, total, color = "#6366f1" }) => {
  const T = useTheme();
  const mounted = useMounted();
  const [hovered, setHovered] = useState(false);
  const pct = total ? ((value / total) * 100).toFixed(1) : null;
  return (
    <div
      onMouseEnter={() => setHovered(true)}
      onMouseLeave={() => setHovered(false)}
      style={{
        display: "flex", alignItems: "center", gap: 10, marginBottom: 4,
        padding: "3px 6px", borderRadius: 4,
        background: hovered ? T.rowHover : "transparent",
        transition: "background 0.15s",
      }}
    >
      <span style={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 11, color: hovered ? T.textBody : T.textSub, width: 120, textAlign: "right", flexShrink: 0, transition: "color 0.15s" }}>{label}</span>
      <div style={{ flex: 1, background: T.surfaceInset, borderRadius: 4, height: 12, overflow: "hidden" }}>
        <div style={{ width: mounted ? `${(value / max) * 100}%` : "0%", background: `linear-gradient(90deg, ${color}, ${color}dd)`, height: "100%", borderRadius: 4, transition: "width 0.6s cubic-bezier(0.22,1,0.36,1)" }} />
      </div>
      <span style={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 10, color: hovered ? T.textBody : T.textFaint, width: hovered && pct ? 74 : 28, textAlign: "right", transition: "color 0.15s", whiteSpace: "nowrap" }}>
        {value}{hovered && pct ? <span style={{ color: T.textFaint }}> · {pct}%</span> : ""}
      </span>
    </div>
  );
};

// --- Protocol Card ---
const ProtocolCard = ({ name, count, bytes, rfc, color }) => {
  const T = useTheme();
  const [hovered, setHovered] = useState(false);
  return (
    <div
      onMouseEnter={() => setHovered(true)}
      onMouseLeave={() => setHovered(false)}
      style={{
        background: T.surface,
        borderRadius: 8,
        padding: "12px 16px",
        border: `1px solid ${T.borderSubtle}`,
        borderLeft: `4px solid ${color}`,
        boxShadow: hovered ? T.shadowMd : T.shadowSm,
        transform: hovered ? "translateY(-1px)" : "none",
        transition: "all 0.2s ease",
        cursor: "default",
      }}
    >
      <div style={{ fontSize: 22, fontWeight: 700, color, fontFamily: "'JetBrains Mono', monospace", lineHeight: 1 }}>{count}</div>
      <div style={{ fontSize: 12, fontWeight: 600, color: T.textBody, marginTop: 2 }}>{name}</div>
      <div style={{ fontSize: 10, color: T.textFaint, marginTop: 2 }}>Bytes: {bytes}</div>
      {rfc && <div style={{ fontSize: 9, color: T.textGhost, marginTop: 1, fontFamily: "'JetBrains Mono', monospace" }}>{rfc}</div>}
    </div>
  );
};

// --- Severity Badge ---
// ENHANCEMENT: badge now pairs the shape glyph with the label — severity is
// never encoded by color alone.
const SeverityBadge = ({ level, count }) => {
  const T = useTheme();
  const c = T.sev[level] || T.textFaint;
  return (
    <span style={{
      display: "inline-flex", alignItems: "center", gap: 4,
      background: `${c}18`, color: c, border: `1px solid ${c}45`,
      fontSize: 10, fontWeight: 700, padding: "2px 8px", borderRadius: 10,
      textTransform: "uppercase", letterSpacing: "0.05em",
    }}>
      <SeverityGlyph level={level} size={8} />
      {count} {level}
    </span>
  );
};

// --- Severity Mini Bar (stacked horizontal bar showing severity distribution) ---
const SeverityBar = () => {
  const T = useTheme();
  const mounted = useMounted();
  const items = [
    { label: "critical", count: 1 },
    { label: "high", count: 1 },
    { label: "medium", count: 2 },
    { label: "low", count: 3 },
  ];
  const total = items.reduce((s, i) => s + i.count, 0);
  return (
    <div style={{ width: "100%", marginTop: 8 }}>
      <div style={{ display: "flex", borderRadius: 6, overflow: "hidden", height: 6, background: T.surfaceInset }}>
        {items.map((item, i) => (
          <div key={i} title={`${item.count} ${item.label}`} style={{ width: mounted ? `${(item.count / total) * 100}%` : "0%", background: T.sev[item.label], transition: "width 0.6s cubic-bezier(0.22,1,0.36,1)" }} />
        ))}
      </div>
    </div>
  );
};

// --- Anomaly Card (compact, used on Overview) ---
const AnomalyCard = ({ title, desc, severity, tags, compact }) => {
  const T = useTheme();
  const [hovered, setHovered] = useState(false);
  return (
    <div
      onMouseEnter={() => setHovered(true)}
      onMouseLeave={() => setHovered(false)}
      style={{
        background: hovered ? T.surfaceAlt : T.surface,
        borderRadius: 8,
        padding: compact ? "10px 14px" : "14px 18px",
        border: `1px solid ${T.borderSubtle}`,
        borderLeft: `4px solid ${T.sev[severity]}`,
        boxShadow: hovered ? T.shadowSm : "none",
        transition: "all 0.15s ease",
        cursor: "default",
      }}
    >
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 10 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 7, minWidth: 0 }}>
          <SeverityGlyph level={severity} size={9} />
          <span style={{ fontSize: compact ? 12 : 13, fontWeight: 600, color: T.textBody, lineHeight: 1.3 }}>{title}</span>
        </div>
        <SeverityBadge level={severity} count="" />
      </div>
      <div style={{ fontSize: 11, color: T.textMute, marginTop: 4, lineHeight: 1.4, paddingLeft: 16 }}>{desc}</div>
      {tags && !compact && (
        <div style={{ display: "flex", gap: 4, marginTop: 8, paddingLeft: 16 }}>
          {tags.map((t, i) => (
            <span key={i} style={{ background: T.surfaceInset, color: T.textSub, fontSize: 9, padding: "2px 8px", borderRadius: 4, fontWeight: 600, letterSpacing: "0.03em" }}>{t}</span>
          ))}
        </div>
      )}
    </div>
  );
};

// --- Donut Chart ---
// ENHANCEMENT: interactive donut — hovering a segment (or its legend row)
// enlarges the arc, dims the rest, and swaps the center readout to show the
// hovered protocol's name, count, and share.
const DonutChart = ({ data, size = 160 }) => {
  const T = useTheme();
  const [hoverIdx, setHoverIdx] = useState(null);
  const total = data.reduce((s, d) => s + d.value, 0);
  let cumulative = 0;
  const r = 54, cx = 80, cy = 80;
  const C = 2 * Math.PI * r;
  const hovered = hoverIdx != null ? data[hoverIdx] : null;
  return (
    <div style={{ display: "flex", alignItems: "center", gap: 16 }}>
      <svg width={size} height={size} viewBox="0 0 160 160" onMouseLeave={() => setHoverIdx(null)}>
        {data.map((d, i) => {
          const pct = d.value / total;
          const offset = C * (1 - cumulative / total);
          cumulative += d.value;
          const isHover = hoverIdx === i;
          const dimmed = hoverIdx != null && !isHover;
          return (
            <circle key={i} cx={cx} cy={cy} r={r} fill="none" stroke={d.color}
              strokeWidth={isHover ? 24 : 18}
              opacity={dimmed ? 0.3 : 1}
              strokeDasharray={`${C * pct} ${C * (1 - pct)}`} strokeDashoffset={offset}
              transform={`rotate(-90 ${cx} ${cy})`}
              onMouseEnter={() => setHoverIdx(i)}
              style={{ transition: "stroke-width 0.15s ease, opacity 0.15s ease", cursor: "pointer" }}
            />
          );
        })}
        {hovered ? (
          <>
            <text x={cx} y={cy - 10} textAnchor="middle" fontSize="11" fontWeight="700" fill={hovered.color}>{hovered.name}</text>
            <text x={cx} y={cy + 8} textAnchor="middle" fontSize="18" fontWeight="700" fill={T.textBody} fontFamily="'JetBrains Mono', monospace">{hovered.value}</text>
            <text x={cx} y={cy + 22} textAnchor="middle" fontSize="9" fill={T.textFaint} fontFamily="'JetBrains Mono', monospace">{((hovered.value / total) * 100).toFixed(1)}%</text>
          </>
        ) : (
          <>
            <text x={cx} y={cy - 4} textAnchor="middle" fontSize="22" fontWeight="700" fill={T.textBody} fontFamily="'JetBrains Mono', monospace">{total}</text>
            <text x={cx} y={cy + 14} textAnchor="middle" fontSize="9" fill={T.textFaint} letterSpacing="0.08em">PACKETS</text>
          </>
        )}
      </svg>
      <div style={{ display: "flex", flexDirection: "column", gap: 3 }}>
        {data.slice(0, 6).map((d, i) => (
          <div key={i}
            onMouseEnter={() => setHoverIdx(i)}
            onMouseLeave={() => setHoverIdx(null)}
            style={{
              display: "flex", alignItems: "center", gap: 6, fontSize: 11, cursor: "pointer",
              padding: "1px 6px", borderRadius: 4, marginLeft: -6,
              background: hoverIdx === i ? T.rowHover : "transparent",
              opacity: hoverIdx != null && hoverIdx !== i ? 0.5 : 1,
              transition: "all 0.15s",
            }}
          >
            <div style={{ width: 8, height: 8, borderRadius: 2, background: d.color, flexShrink: 0 }} />
            <span style={{ color: T.textSub }}>{d.name}</span>
            <span style={{ color: T.textFaint, fontFamily: "'JetBrains Mono', monospace", fontSize: 10 }}>({d.value})</span>
          </div>
        ))}
      </div>
    </div>
  );
};

// --- Traffic Over Time chart (multi-protocol) ---
// ENHANCEMENT: lines draw in on mount; hovering the chart shows a crosshair
// with per-protocol dots and a tooltip listing exact values at that instant.
const TrafficChart = () => {
  const T = useTheme();
  const wrapRef = useRef(null);
  const [hoverIdx, setHoverIdx] = useState(null);
  const protocols = [
    { name: "ET-0x043d", color: "#06b6d4", data: [0,0,0,0,0,1.2,4.5,8.2,15.1,21.1,18.3,14.2,10.1,6.5,3.2,1.8,0.9,0.4,0.2,0.1,0,0,0,0,0,0,0,0,0,0] },
    { name: "EAPoL", color: "#8b5cf6", data: [0,0,0,0,0.3,0.8,2.1,5.4,8.7,10.2,8.5,6.2,4.8,3.1,2.0,1.2,0.6,0.3,0.1,0,0,0,0,0,0,0,0,0,0,0] },
    { name: "RADIUS", color: "#ec4899", data: [0,0,0,0,0,0.4,1.5,3.2,5.8,6.3,5.1,3.9,2.8,1.9,1.1,0.5,0.2,0.1,0,0,0,0,0,0,0,0,0,0,0,0] },
    { name: "DHCP", color: "#6366f1", data: [0,0,0.2,0.5,0.8,1.2,1.8,2.5,3.1,2.8,2.2,1.6,1.1,0.7,0.4,0.2,0.1,0,0,0,0,0,0,0,0,0,0,0,0,0] },
    { name: "EDP", color: "#10b981", data: [0.2,0.2,0.3,0.3,0.4,0.5,0.6,0.8,1.2,1.5,1.3,1.0,0.8,0.6,0.5,0.4,0.3,0.3,0.2,0.2,0.2,0.2,0.2,0.2,0.2,0.2,0.2,0.2,0.2,0.2] },
    { name: "ARP", color: "#f59e0b", data: [0.1,0.1,0.2,0.3,0.5,0.8,1.2,1.8,2.4,2.8,2.3,1.7,1.2,0.8,0.5,0.3,0.2,0.1,0.1,0.1,0.1,0.1,0.1,0.1,0.1,0.1,0.1,0.1,0.1,0.1] },
    { name: "ET-0x000e", color: "#f97316", data: [0,0,0,0,0,0.1,0.3,0.5,0.9,1.1,0.8,0.5,0.3,0.2,0.1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0] },
    { name: "ET-0x0100", color: "#84cc16", data: [0,0,0,0.1,0.2,0.3,0.5,0.7,1.0,1.2,0.9,0.6,0.4,0.3,0.2,0.1,0,0,0,0,0,0,0,0,0,0,0,0,0,0] },
  ];
  const allMax = Math.max(...protocols.flatMap(p => p.data));
  const W = 600, H = 180, padL = 50, padR = 10, padT = 10, padB = 30;
  const chartW = W - padL - padR, chartH = H - padT - padB;
  const n = protocols[0].data.length;
  const toX = i => padL + (i / (n - 1)) * chartW;
  const toY = v => padT + chartH - (v / allMax) * chartH;
  const makePath = data => data.map((v, i) => `${i === 0 ? "M" : "L"}${toX(i).toFixed(1)},${toY(v).toFixed(1)}`).join(" ");
  const makeArea = data => makePath(data) + ` L${toX(n-1).toFixed(1)},${toY(0).toFixed(1)} L${toX(0).toFixed(1)},${toY(0).toFixed(1)} Z`;
  const yTicks = [0, 5.3, 10.5, 15.8, 21.1];

  const handleMove = (e) => {
    const rect = wrapRef.current?.getBoundingClientRect();
    if (!rect) return;
    const relX = ((e.clientX - rect.left) / rect.width) * W;
    if (relX < padL - 6 || relX > W - padR + 6) { setHoverIdx(null); return; }
    const idx = Math.round(((relX - padL) / chartW) * (n - 1));
    setHoverIdx(Math.max(0, Math.min(n - 1, idx)));
  };

  const hoverTime = hoverIdx != null ? ((hoverIdx / (n - 1)) * 30).toFixed(1) : null;
  const hoverVals = hoverIdx != null
    ? protocols.map(p => ({ name: p.name, color: p.color, v: p.data[hoverIdx] })).filter(p => p.v > 0).sort((a, b) => b.v - a.v)
    : [];
  const tooltipLeftPct = hoverIdx != null ? (toX(hoverIdx) / W) * 100 : 0;
  const flipTooltip = tooltipLeftPct > 62;

  return (
    <div ref={wrapRef} style={{ position: "relative" }} onMouseMove={handleMove} onMouseLeave={() => setHoverIdx(null)}>
      <svg viewBox={`0 0 ${W} ${H}`} style={{ width: "100%", height: 200, display: "block" }}>
        {yTicks.map((v, i) => (
          <g key={i}>
            <line x1={padL} y1={toY(v)} x2={W - padR} y2={toY(v)} stroke={T.gridLine} strokeWidth="1" />
            <text x={padL - 8} y={toY(v) + 3.5} textAnchor="end" fontSize="8" fill={T.textFaint} fontFamily="'JetBrains Mono', monospace">{v === 0 ? "0 B/s" : `${v.toFixed(1)} KB/s`}</text>
          </g>
        ))}
        {[0, 15, 30].map((s, i) => (
          <text key={i} x={toX((s / 30) * (n - 1))} y={H - 6} textAnchor="middle" fontSize="8" fill={T.textFaint} fontFamily="'JetBrains Mono', monospace">{s === 0 ? "0s" : `${s.toFixed(1)}s`}</text>
        ))}
        <line x1={padL} y1={padT} x2={padL} y2={padT + chartH} stroke={T.axis} strokeWidth="1" />
        <line x1={padL} y1={padT + chartH} x2={W - padR} y2={padT + chartH} stroke={T.axis} strokeWidth="1" />
        {protocols.map((p, i) => <path key={`a${i}`} d={makeArea(p.data)} fill={p.color} opacity="0.06" className="ni-chart-area" />)}
        {protocols.map((p, i) => (
          <path key={`l${i}`} d={makePath(p.data)} fill="none" stroke={p.color} strokeWidth="1.8" strokeLinejoin="round"
            pathLength="1" className="ni-chart-line" style={{ animationDelay: `${i * 0.06}s` }} />
        ))}
        {/* Crosshair + value dots */}
        {hoverIdx != null && (
          <g className="ni-fade">
            <line x1={toX(hoverIdx)} y1={padT} x2={toX(hoverIdx)} y2={padT + chartH} stroke={T.textFaint} strokeWidth="1" strokeDasharray="3 3" />
            {protocols.filter(p => p.data[hoverIdx] > 0).map((p, i) => (
              <circle key={i} cx={toX(hoverIdx)} cy={toY(p.data[hoverIdx])} r="3" fill={p.color} stroke={T.surface} strokeWidth="1.5" />
            ))}
          </g>
        )}
      </svg>
      {/* Hover tooltip (HTML overlay so text stays crisp at any width) */}
      {hoverIdx != null && hoverVals.length > 0 && (
        <div className="ni-fade" style={{
          position: "absolute", top: 4,
          left: flipTooltip ? "auto" : `calc(${tooltipLeftPct}% + 10px)`,
          right: flipTooltip ? `calc(${100 - tooltipLeftPct}% + 10px)` : "auto",
          background: T.tooltipBg, color: T.tooltipText, border: `1px solid ${T.tooltipBorder}`,
          borderRadius: 8, padding: "8px 10px", fontSize: 10, pointerEvents: "none",
          boxShadow: T.shadowMd, zIndex: 5, minWidth: 120,
        }}>
          <div style={{ fontFamily: "'JetBrains Mono', monospace", fontWeight: 700, marginBottom: 5, fontSize: 10, opacity: 0.85 }}>t = {hoverTime}s</div>
          {hoverVals.slice(0, 6).map((p, i) => (
            <div key={i} style={{ display: "flex", alignItems: "center", gap: 6, lineHeight: 1.7 }}>
              <div style={{ width: 7, height: 7, borderRadius: 2, background: p.color, flexShrink: 0 }} />
              <span style={{ flex: 1, opacity: 0.9 }}>{p.name}</span>
              <span style={{ fontFamily: "'JetBrains Mono', monospace", fontWeight: 600 }}>{p.v.toFixed(1)} KB/s</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};

// --- Data ---
const protocolData = [
  { name: "ARP", value: 55, color: "#f59e0b" }, { name: "EAPoL", value: 50, color: "#8b5cf6" },
  { name: "ET-0x043d", value: 36, color: "#06b6d4" }, { name: "RADIUS", value: 23, color: "#ec4899" },
  { name: "DHCP", value: 12, color: "#6366f1" }, { name: "EDP", value: 13, color: "#10b981" },
  { name: "LLDP", value: 11, color: "#f97316" }, { name: "ICMP", value: 6, color: "#ef4444" },
  { name: "OSPF", value: 3, color: "#14b8a6" }, { name: "Others", value: 42, color: "#cbd5e1" },
];

const protocolCards = [
  { name: "ARP", count: 55, bytes: "3,520", rfc: "RFC 826", color: "#f59e0b" },
  { name: "EAPoL", count: 50, bytes: "6,592", rfc: "IEEE 802.1X", color: "#8b5cf6" },
  { name: "ET-0x043D", count: 36, bytes: "10,829", rfc: "", color: "#06b6d4" },
  { name: "RADIUS", count: 23, bytes: "6,338", rfc: "RFC 2865", color: "#ec4899" },
  { name: "EDP", count: 13, bytes: "3,798", rfc: "", color: "#10b981" },
  { name: "ET-0x0100", count: 13, bytes: "1,428", rfc: "", color: "#64748b" },
  { name: "DHCP", count: 12, bytes: "6,060", rfc: "RFC 2131", color: "#6366f1" },
  { name: "ET-0x000E", count: 12, bytes: "1,997", rfc: "", color: "#94a3b8" },
  { name: "NBNS", count: 12, bytes: "1,368", rfc: "", color: "#0ea5e9" },
  { name: "LLDP", count: 11, bytes: "1,398", rfc: "IEEE 802.1AB", color: "#f97316" },
  { name: "ICMP", count: 6, bytes: "384", rfc: "RFC 792", color: "#ef4444" },
  { name: "OSPF", count: 3, bytes: "246", rfc: "RFC 5340", color: "#14b8a6" },
  { name: "TCP", count: 2, bytes: "140", rfc: "RFC 793", color: "#a855f7" },
  { name: "DNS", count: 2, bytes: "174", rfc: "RFC 1035", color: "#3b82f6" },
  { name: "NTP", count: 1, bytes: "94", rfc: "RFC 5905", color: "#84cc16" },
];

const srcIPs = [
  { ip: "10.1.1.10", count: 46 }, { ip: "10.127.11.166", count: 34 },
  { ip: "0.0.0.0", count: 20 }, { ip: "10.127.11.254", count: 9 }, { ip: "10.1.1.30", count: 7 },
];
const dstIPs = [
  { ip: "10.1.1.1", count: 38 }, { ip: "10.127.6.195", count: 23 },
  { ip: "255.255.255.255", count: 12 }, { ip: "10.1.1.255", count: 12 },
  { ip: "134.141.23.210", count: 8 }, { ip: "10.1.1.10", count: 7 },
  { ip: "10.127.11.144", count: 6 }, { ip: "10.1.1.30", count: 4 },
];

const anomalies = [
  { title: "ARP+IP Mismatch: 1 IPs with multiple MACs", desc: "ARP anomalies correlate with IP-to-MAC inconsistency for 0.0.0.0 — strong MITM indicator", severity: "critical", tags: ["L2+L3", "CROSS-LAYER"] },
  { title: "IP Spoofing Suspect: 0.0.0.0", desc: "IP 0.0.0.0 seen from 4 different MACs — possible ARP spoofing/MITM", severity: "high", tags: ["L3", "IP"] },
  { title: "ARP: 55 requests, 0 responses", desc: "All 55 ARP requests went unanswered — service down or filtered", severity: "medium", tags: ["L3-L7", "ARP"] },
  { title: "ICMP: 6 requests, 0 responses", desc: "All 6 ICMP requests went unanswered — service down or filtered", severity: "medium", tags: ["L3-L7", "ICMP"] },
  { title: "ARP: 7 unanswered pairs", desc: "7 ARP requests without replies — dead hosts or ACL filtering", severity: "low", tags: ["L2", "ARP"] },
  { title: "TTL Anomaly: TTL=1", desc: "3 packets with unusual TTL=1 (dominant=64 at 75.4%)", severity: "low", tags: ["L3", "IP"] },
  { title: "TTL Anomaly: TTL=128", desc: "12 packets with unusual TTL=128 (dominant=64 at 75.4%)", severity: "low", tags: ["L3", "IP"] },
];

// ENHANCEMENT: canned AI explanations for the inline "Explain" expansion —
// keyed by anomaly index, shown after a simulated analysis delay.
const anomalyExplanations = [
  "The capture shows IP 0.0.0.0 claimed by multiple distinct MAC addresses within the same window that ARP anomalies spike. When one IP maps to several L2 identities, an attacker may be poisoning ARP caches to intercept traffic (man-in-the-middle). Recommended: enable DHCP snooping + Dynamic ARP Inspection on the access VLAN, and check `show iparp` on 10.127.11.166 for conflicting entries.",
  "Four different source MACs originated traffic claiming 0.0.0.0. While 0.0.0.0 is legitimate during DHCP DISCOVER, four distinct clients cycling simultaneously is unusual for this capture size. Cross-reference with the DHCP transactions on VLAN 123 — if transaction IDs don't align, treat this as spoofing. Mitigation: IP Source Guard on untrusted ports.",
  "55 ARP requests received zero replies. The most common benign cause is a capture point that only sees one direction of traffic (SPAN misconfiguration). If the mirror session is bidirectional, the target hosts are down, or an ACL/isolation policy is dropping replies. Verify with `show access-list` and confirm the mirror config includes both ingress and egress.",
  "All 6 ICMP echo requests went unanswered. Combined with the unanswered ARP pattern, this points to either unreachable hosts or ICMP filtering upstream. TTL on the requests was 64 (locally originated), so the drop is happening beyond the first hop. Try tracing from the switch: `ping <dst> from vlan <name>`.",
  "7 ARP requests have no matching replies within the capture window. At this volume it's likely stale neighbor entries being refreshed for hosts that have left the segment. No action needed unless these IPs should be live — then check port state and FDB entries.",
  "3 packets arrived with TTL=1 against a dominant TTL of 64. TTL=1 is expected for link-local multicast (OSPF Hello uses TTL=1 by design) — the OSPF traffic in this capture accounts for these. This is informational, not a threat.",
  "12 packets show TTL=128, which typically indicates Windows-originated traffic (default TTL 128) on a segment dominated by TTL 64 (Linux/network OS). This is an OS fingerprint mix, not an attack — but if this VLAN should contain only infrastructure devices, identify the Windows host via its MAC OUI.",
];

const trafficLegend = [
  { name: "ET-0x043d", color: "#06b6d4" }, { name: "EAPoL", color: "#8b5cf6" },
  { name: "RADIUS", color: "#ec4899" }, { name: "DHCP", color: "#6366f1" },
  { name: "EDP", color: "#10b981" }, { name: "ARP", color: "#f59e0b" },
  { name: "ET-0x000e", color: "#f97316" }, { name: "ET-0x0100", color: "#84cc16" },
];

const aiSubTabs = [
  { id: "chat", label: "Chat", icon: "💬" },
  { id: "rfc", label: "RFC / EXOS", icon: "📖" },
  { id: "mcp", label: "MCP", icon: "🛰️" },
];

const captureQuickChecks = [
  { label: "L2/L3 Compliance", icon: "✅" },
  { label: "State Machine", icon: "🔄" },
  { label: "Timing/Ordering", icon: "⏱️" },
  { label: "Error Conditions", icon: "⚡" },
];

const pcapQuickActions = [
  { label: "Stats" }, { label: "Security" }, { label: "TCP Sessions" }, { label: "Full Report" },
];

// ENHANCEMENT: example questions for the AI drawer's empty state — clicking
// one pre-fills the input, making the empty state an on-ramp instead of dead space.
const aiExampleQuestions = [
  "Why did all 55 ARP requests go unanswered?",
  "Is the 0.0.0.0 multi-MAC pattern a real MITM risk?",
  "Summarize the SSH session between .210 and .166",
  "Which EXOS command shows DHCP snooping bindings?",
];

const rfcProtocolList = ["ARP", "DHCP", "TCP", "SSH", "LLDP", "DNS", "OSPF"];

const mcpQuickActionGroups = [
  { group: "Switching & VLANs", actions: ["VLANs", "Down Ports", "Port Stats"] },
  { group: "System", actions: ["Routes", "Firmware", "Health", "Tools"] },
];

const navItems = [
  { id: "overview", label: "Overview", emoji: "📊" },
  { id: "packet", label: "Packet Summary", emoji: "📋" },
  { id: "protocol", label: "Protocol Flow Summary", emoji: "📡" },
  { id: "anomaly", label: "Anomaly Detection", emoji: "⚠️" },
  { id: "trap", label: "Trap Analysis", emoji: "🧪" },
  { id: "terminal", label: "Terminal", emoji: "💻" },
];

const tabDescriptions = {
  overview: "Capture at a glance",
  packet: "Individual packet inspection",
  protocol: "Protocol breakdown, top talkers & flow analysis",
  anomaly: "Security findings & risk assessment",
  trap: "SNMP trap event timeline",
  terminal: "CLI diagnostics",
};

// ENHANCEMENT: cycling placeholder examples for the packet filter — teaches
// the filter syntax passively while the field is idle.
const filterPlaceholders = [
  "tcp — show only TCP packets",
  "ip 10.127 — match source or dest prefix",
  "port 443 — filter by port",
  "flags RST — match TCP flags",
  "vlan 4094 — filter by VLAN tag",
  "mac 00:e0:2b — match MAC prefix",
  "bookmarked — show starred packets",
];

// ENHANCEMENT: filter syntax cheatsheet rows (toggled via the ? button).
const filterCheatsheet = [
  { syntax: "tcp / arp / ssh …", desc: "Protocol name" },
  { syntax: "ip 10.127.x", desc: "Source or destination IP prefix" },
  { syntax: "port 443", desc: "TCP/UDP port" },
  { syntax: "flags RST", desc: "TCP flag match" },
  { syntax: "vlan 4094", desc: "802.1Q VLAN tag" },
  { syntax: "mac aa:bb", desc: "MAC address prefix" },
  { syntax: "bookmarked", desc: "Only starred packets" },
];

// ===== MAIN APP =====
export default function NetworkInsights() {
  const [activeTab, setActiveTab] = useState("overview");
  const [aiOpen, setAiOpen] = useState(false);
  const [aiInput, setAiInput] = useState("");
  const [aiSubTab, setAiSubTab] = useState("chat");
  const [drawerWidth, setDrawerWidth] = useState(340);
  const [isResizing, setIsResizing] = useState(false);
  // ENHANCEMENT: dark mode state — NOC environments are often dim-lit.
  const [darkMode, setDarkMode] = useState(false);
  const T = darkMode ? THEMES.dark : THEMES.light;
  const DRAWER_MIN = 320;
  const DRAWER_WIDE = 620;
  const drawerMaxRef = useRef(900);

  useEffect(() => {
    const updateMax = () => { drawerMaxRef.current = Math.round(window.innerWidth * 0.7); };
    updateMax();
    window.addEventListener("resize", updateMax);
    return () => window.removeEventListener("resize", updateMax);
  }, []);

  useEffect(() => {
    if (!isResizing) return;
    const onMove = (e) => {
      const fromRight = window.innerWidth - e.clientX;
      const clamped = Math.min(Math.max(fromRight, DRAWER_MIN), drawerMaxRef.current);
      setDrawerWidth(clamped);
    };
    const onUp = () => setIsResizing(false);
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
    return () => {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };
  }, [isResizing]);

  const toggleWideDrawer = () => {
    setDrawerWidth(w => (w >= DRAWER_WIDE ? 340 : DRAWER_WIDE));
  };

  const [rfcProtocol, setRfcProtocol] = useState(null);
  const [rfcLookup, setRfcLookup] = useState("");
  const [rfcMode, setRfcMode] = useState("rfc");
  const [mcpSwitchIp, setMcpSwitchIp] = useState("10.127.11.166");
  const [mcpActionsOpen, setMcpActionsOpen] = useState(true);
  const [turnCount, setTurnCount] = useState(0);

  const clearAiContext = () => {
    setAiInput("");
    setRfcProtocol(null);
    setRfcLookup("");
    setMcpSwitchIp("10.127.11.166");
    setTurnCount(0);
  };
  const [topoTab, setTopoTab] = useState("merged");
  // ENHANCEMENT: topology bar can now be minimized out of the way.
  const [topoMinimized, setTopoMinimized] = useState(false);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [pktFilter, setPktFilter] = useState("");
  const [selectedRow, setSelectedRow] = useState(null);
  const [inspectTab, setInspectTab] = useState("tree");
  const [activeProtoFilters, setActiveProtoFilters] = useState([]);
  const [protoSubTab, setProtoSubTab] = useState("stats");
  const [activeProtoTab, setActiveProtoTab] = useState("EDP");
  const [expandedSections, setExpandedSections] = useState([]);
  const [anomalyFilter, setAnomalyFilter] = useState("all");
  const [anomalySearch, setAnomalySearch] = useState("");

  // ENHANCEMENT: packet-table sorting state (column key + direction).
  const [sortKey, setSortKey] = useState(null);
  const [sortDir, setSortDir] = useState("asc");
  // ENHANCEMENT: cycling filter placeholder + syntax cheatsheet toggle.
  const [placeholderIdx, setPlaceholderIdx] = useState(0);
  const [cheatsheetOpen, setCheatsheetOpen] = useState(false);
  // ENHANCEMENT: inline "Explain" expansion state for anomaly cards.
  const [explainOpen, setExplainOpen] = useState(null);      // index of open explanation
  const [explainLoading, setExplainLoading] = useState(null); // index currently "analyzing"
  // ENHANCEMENT: hover state for flow diagram row highlighting.
  const [flowHover, setFlowHover] = useState(null);
  const pktFilterRef = useRef(null);

  useEffect(() => {
    const t = setInterval(() => setPlaceholderIdx(i => (i + 1) % filterPlaceholders.length), 3200);
    return () => clearInterval(t);
  }, []);

  // ENHANCEMENT: keyboard shortcuts for power users.
  //   /      focus the packet filter (jumps to Packet Summary if needed)
  //   Esc    close cheatsheet → deselect row → close AI drawer (in that order)
  //   1–6    switch tabs
  //   d      toggle dark mode
  useEffect(() => {
    const onKey = (e) => {
      const tag = (e.target.tagName || "").toLowerCase();
      const typing = tag === "input" || tag === "textarea" || tag === "select" || e.target.isContentEditable;
      if (e.key === "Escape") {
        if (typing) { e.target.blur(); return; }
        setCheatsheetOpen(c => {
          if (c) return false;
          setSelectedRow(sr => {
            if (sr != null) return null;
            setAiOpen(false);
            return null;
          });
          return false;
        });
        return;
      }
      if (typing) return;
      if (e.key === "/") {
        e.preventDefault();
        setActiveTab("packet");
        setTimeout(() => pktFilterRef.current?.focus(), 50);
        return;
      }
      if (e.key === "d") { setDarkMode(m => !m); return; }
      if (e.key === "?") { setActiveTab("packet"); setCheatsheetOpen(o => !o); return; }
      const idx = parseInt(e.key, 10);
      if (idx >= 1 && idx <= navItems.length) setActiveTab(navItems[idx - 1].id);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const handleExplain = (idx) => {
    if (explainOpen === idx) { setExplainOpen(null); return; }
    setExplainLoading(idx);
    setExplainOpen(null);
    setTimeout(() => {
      setExplainLoading(null);
      setExplainOpen(idx);
    }, 750);
  };

  // --- Overview ---
  const renderOverview = () => (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      {/* KPI Strip — 3×2 grid */}
      {/* ENHANCEMENT: trend arrows added where a direction is meaningful. */}
      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr 1fr", gap: 12 }}>
        <KPICard value="1.4 KB/s" label="Avg Throughput" color={T.accentBright} sparkData={[0,2,1,3,8,15,21,18,12,6,3,1]} trend="down" />
        <KPICard value="251" label="Packets" sublabel="43.3 KB · 30.0s span" color="#8b5cf6" sparkData={[2,5,8,15,22,30,25,18,10,5,2,1]} trend="flat" />
        <KPICard value="10" label="Devices" sublabel="5 src · 10 dst" color="#06b6d4" />
        <KPICard value="15" label="Protocols" sublabel="43.3 KB total" color="#10b981" />
        <KPICard value="7" label="Anomalies" sublabel="1 critical" color="#f59e0b" trend="up" onClick={() => setActiveTab("anomaly")} />
        <KPICard value="Critical" label="Risk Level" sublabel="heuristic" color={T.sev.critical} onClick={() => setActiveTab("anomaly")} />
      </div>

      {/* Traffic + side column */}
      <div style={{ display: "flex", gap: 14 }}>
        <Card style={{ flex: 2 }}>
          <SectionHeader title="Traffic Over Time" right="bytes/sec · 30.0s span" />
          <TrafficChart />
          <div style={{ display: "flex", gap: 14, marginTop: 10, flexWrap: "wrap" }}>
            {trafficLegend.map((p, i) => (
              <div key={i} style={{ display: "flex", alignItems: "center", gap: 5, fontSize: 10 }}>
                <svg width="16" height="8" viewBox="0 0 16 8"><line x1="0" y1="4" x2="16" y2="4" stroke={p.color} strokeWidth="2" /><circle cx="8" cy="4" r="2.5" fill={p.color} /></svg>
                <span style={{ color: T.textMute }}>{p.name}</span>
              </div>
            ))}
          </div>
        </Card>

        <div style={{ flex: 1, display: "flex", flexDirection: "column", gap: 14, minWidth: 250 }}>
          {/* Network Map */}
          <Card style={{ flex: 1 }}>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <span style={{ fontSize: 12, fontWeight: 700, color: T.textBody, letterSpacing: "0.04em", textTransform: "uppercase" }}>Network Map</span>
              <span style={{ fontSize: 8, background: T.warnSoftBg, color: T.warnSoftText, padding: "2px 6px", borderRadius: 4, fontWeight: 700, letterSpacing: "0.06em" }}>EXPERIMENTAL</span>
            </div>
            <div style={{ fontSize: 10, color: T.textFaint, marginTop: 2 }}>14 hosts · 12 flows</div>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "center", height: 80 }}>
              <svg width="140" height="60" viewBox="0 0 140 60">
                <circle cx="20" cy="30" r="8" fill="#6366f1" opacity="0.7" /><circle cx="70" cy="15" r="6" fill="#06b6d4" opacity="0.7" /><circle cx="70" cy="45" r="6" fill="#06b6d4" opacity="0.7" />
                <circle cx="120" cy="20" r="5" fill="#10b981" opacity="0.7" /><circle cx="120" cy="40" r="5" fill="#10b981" opacity="0.7" />
                <line x1="28" y1="28" x2="64" y2="17" stroke={T.textFaint} strokeWidth="1" opacity="0.4" /><line x1="28" y1="32" x2="64" y2="43" stroke={T.textFaint} strokeWidth="1" opacity="0.4" />
                <line x1="76" y1="17" x2="115" y2="22" stroke={T.textFaint} strokeWidth="1" opacity="0.4" /><line x1="76" y1="43" x2="115" y2="38" stroke={T.textFaint} strokeWidth="1" opacity="0.4" />
                <text x="20" y="48" textAnchor="middle" fontSize="5" fill={T.textMute}>switch</text><text x="120" y="52" textAnchor="middle" fontSize="5" fill={T.textMute}>hosts</text>
              </svg>
            </div>
          </Card>
          {/* Protocol Mix */}
          <Card style={{ flex: 1 }}>
            <SectionHeader title="Protocol Distribution" />
            <DonutChart data={protocolData} size={120} />
          </Card>
        </div>
      </div>

      {/* Anomaly Summary */}
      <Card>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <span style={{ fontSize: 12, fontWeight: 700, color: T.textBody, letterSpacing: "0.04em", textTransform: "uppercase" }}>Anomaly Summary</span>
            <span style={{ fontSize: 10, color: T.textMute, background: T.surfaceInset, padding: "2px 8px", borderRadius: 8, fontFamily: "'JetBrains Mono', monospace" }}>7 found</span>
          </div>
          <div style={{ display: "flex", gap: 5 }}>
            <SeverityBadge level="critical" count={1} /><SeverityBadge level="high" count={1} />
            <SeverityBadge level="medium" count={2} /><SeverityBadge level="low" count={3} />
          </div>
        </div>
        <SeverityBar />
        <div style={{ display: "flex", flexDirection: "column", gap: 8, marginTop: 12 }}>
          {anomalies.slice(0, 3).map((a, i) => <AnomalyCard key={i} {...a} compact />)}
        </div>
        <button onClick={() => setActiveTab("anomaly")} style={{ marginTop: 12, background: "none", border: `1px solid ${T.borderStrong}`, borderRadius: 6, padding: "6px 16px", fontSize: 11, color: T.accent, fontWeight: 600, cursor: "pointer", transition: "all 0.15s" }}
          onMouseEnter={e => { e.currentTarget.style.background = T.accent; e.currentTarget.style.color = "#fff"; e.currentTarget.style.borderColor = T.accent; }}
          onMouseLeave={e => { e.currentTarget.style.background = "none"; e.currentTarget.style.color = T.accent; e.currentTarget.style.borderColor = T.borderStrong; }}
        >View all 7 findings →</button>
      </Card>
    </div>
  );

  // --- Protocol Flow ---
  const toggleSection = (id) => setExpandedSections(prev => prev.includes(id) ? prev.filter(s => s !== id) : [...prev, id]);

  const bandwidthData = [
    { name: "EDP", bytes: "6,100B", pct: 100, color: "#10b981" },
    { name: "DHCP", bytes: "1,515B", pct: 25, color: "#6366f1" },
    { name: "ARP", bytes: "1,216B", pct: 20, color: "#f59e0b" },
    { name: "SSH", bytes: "520B", pct: 8.5, color: "#0ea5e9" },
    { name: "TCP", bytes: "350B", pct: 5.7, color: "#a855f7" },
    { name: "ICMP", bytes: "236B", pct: 3.9, color: "#ef4444" },
    { name: "OSPF", bytes: "82B", pct: 1.3, color: "#14b8a6" },
  ];

  const protoTabCounts = [
    { name: "EDP", count: 20 }, { name: "TCP", count: 5 }, { name: "SSH", count: 4 },
    { name: "DHCP", count: 3 }, { name: "OSPF", count: 1 },
  ];

  const protoTableData = {
    EDP: [
      { no: 13, src: "00:e0:2b:00:00:01", dst: "00:e0:2b:00:00:00", len: "358B", info: "EDP — Extreme Discovery Protocol [Stack] slot/port 0/8 v34.1.0.255" },
      { no: 14, src: "00:e0:2b:00:00:01", dst: "00:e0:2b:00:00:00", len: "350B", info: "EDP — Extreme Discovery Protocol [Stack] slot/port 1/0 v34.1.0.255" },
      { no: 15, src: "00:e0:2b:00:00:01", dst: "00:e0:2b:00:00:00", len: "358B", info: "EDP — Extreme Discovery Protocol [Stack] slot/port 0/0 v34.1.0.255" },
      { no: 17, src: "00:e0:2b:00:00:01", dst: "00:e0:2b:00:00:00", len: "350B", info: "EDP — Extreme Discovery Protocol [Stack] slot/port 2/47 v34.1.0.255" },
      { no: 25, src: "00:e0:2b:00:00:01", dst: "00:e0:2b:00:00:00", len: "358B", info: "EDP — Extreme Discovery Protocol [Stack] slot/port 0/14 v34.1.0.255" },
      { no: 27, src: "00:e0:2b:00:00:01", dst: "00:e0:2b:00:00:00", len: "362B", info: "EDP — Extreme Discovery Protocol [465client] slot/port 0/12 v33.6.0.255" },
      { no: 28, src: "00:e0:2b:00:00:01", dst: "00:e0:2b:00:00:00", len: "362B", info: "EDP — Extreme Discovery Protocol [X465-24MU-24W] slot/port 0/30 v34.1.0..." },
      { no: 29, src: "00:e0:2b:00:00:01", dst: "00:e0:2b:00:00:00", len: "98B", info: "EDP — Extreme Discovery Protocol" },
      { no: 30, src: "00:e0:2b:00:00:01", dst: "00:e0:2b:00:00:00", len: "358B", info: "EDP — Extreme Discovery Protocol [Stack] slot/port 1/1 v34.1.0.255" },
      { no: 31, src: "00:e0:2b:00:00:01", dst: "00:e0:2b:00:00:00", len: "94B", info: "EDP — Extreme Discovery Protocol" },
      { no: 33, src: "00:e0:2b:00:00:01", dst: "00:e0:2b:00:00:00", len: "358B", info: "EDP — Extreme Discovery Protocol [Stack] slot/port 2/0 v34.1.0.255" },
    ],
    TCP: [
      { no: 1, src: "134.141.23.210:50767", dst: "10.127.11.166:22", len: "70B", info: "50767 → 22 [ACK] Seq=0 Ack=864769982 Win=2047" },
      { no: 2, src: "134.141.23.210:50767", dst: "10.127.11.166:22", len: "70B", info: "50767 → 22 [ACK] Seq=0 Ack=864770158 Win=2046" },
      { no: 4, src: "10.127.11.166:22", dst: "134.141.23.210:50767", len: "70B", info: "22 → 50767 [ACK] Seq=0 Ack=48 Win=501" },
      { no: 6, src: "10.127.11.166:22", dst: "134.141.23.210:50767", len: "70B", info: "22 → 50767 [ACK] Seq=0 Ack=96 Win=501" },
      { no: 20, src: "134.141.23.210:50767", dst: "10.127.11.166:22", len: "70B", info: "50767 → 22 [ACK] Seq=96 Win=2046" },
    ],
    SSH: [
      { no: 3, src: "134.141.23.210:50767", dst: "10.127.11.166:22", len: "118B", info: "[ACK|PSH] SSH Message 139" },
      { no: 5, src: "134.141.23.210:50767", dst: "10.127.11.166:22", len: "118B", info: "[ACK|PSH] SSH Message 215" },
      { no: 36, src: "10.127.11.166:22", dst: "134.141.23.210:50767", len: "262B", info: "[ACK|PSH] SSH Message 424" },
      { no: 40, src: "134.141.23.210:50767", dst: "10.127.11.166:22", len: "118B", info: "[ACK|PSH] SSH Message 310" },
    ],
    DHCP: [
      { no: 42, src: "10.1.1.10", dst: "255.255.255.255", len: "342B", info: "DHCP Discover — Transaction ID 0x3a2f1b" },
      { no: 43, src: "10.1.1.1", dst: "10.1.1.10", len: "548B", info: "DHCP Offer — Your IP: 10.1.1.10" },
      { no: 44, src: "10.1.1.10", dst: "255.255.255.255", len: "342B", info: "DHCP Request — Requested IP: 10.1.1.10" },
    ],
    OSPF: [
      { no: 22, src: "10.127.11.166", dst: "224.0.0.5", len: "82B", info: "OSPF Hello Packet — Area 0.0.0.0 Router 10.127.11.166" },
    ],
  };

  const flowEvents = [
    { time: "0.000s", from: 1, to: 3, label: "TCP ACK [SSH]", style: "dotted", color: "#a855f7" },
    { time: "0.111s", from: 1, to: 3, label: "TCP ACK [SSH]", style: "dotted", color: "#a855f7" },
    { time: "0.111s", from: 1, to: 3, label: "SSH Message", style: "dotted", color: "#0ea5e9" },
    { time: "0.155s", from: 3, to: 1, label: "TCP ACK [SSH]", style: "dotted", color: "#a855f7" },
    { time: "0.415s", from: 1, to: 3, label: "SSH Message", style: "dotted", color: "#0ea5e9" },
    { time: "0.415s", from: 3, to: 1, label: "TCP ACK [SSH]", style: "dotted", color: "#a855f7" },
    { time: "0.677s", from: 0, to: 0, label: "ARP Request ×8", style: "bullet", color: "#f59e0b" },
    { time: "1.217s", from: 1, to: 3, label: "ICMP Echo Request", style: "dashed", color: "#64748b" },
    { time: "1.479s", from: 1, to: 3, label: "ICMP Echo Reply", style: "dashed", color: "#64748b" },
    { time: "2.264s", from: 0, to: 0, label: "ARP Request ×11", style: "bullet", color: "#f59e0b" },
    { time: "2.887s", from: 0, to: 0, label: "EDP ×20", style: "bullet", color: "#10b981" },
    { time: "3.558s", from: 1, to: 4, label: "OSPF Hello", style: "solid", color: "#14b8a6" },
    { time: "6.233s", from: 1, to: 3, label: "ICMP Echo Request", style: "dashed", color: "#64748b" },
    { time: "6.518s", from: 1, to: 3, label: "ICMP Echo Reply", style: "dashed", color: "#64748b" },
    { time: "9.791s", from: 3, to: 4, label: "DHCP Discover →", style: "solid", color: "#6366f1" },
    { time: "10.110s", from: 1, to: 3, label: "SSH Message", style: "dotted", color: "#0ea5e9" },
    { time: "10.110s", from: 3, to: 1, label: "TCP ACK [SSH]", style: "dotted", color: "#a855f7" },
  ];

  const flowHosts = [
    { name: "Switch 1", detail: "00:e0:2b:00:00:01 · Swit...", color: "#6366f1" },
    { name: "Router", detail: "134.141.23.210 · Router", color: "#06b6d4" },
    { name: "00:e0:2b:00:00:00", detail: "Extreme-EDP · host", color: "#94a3b8" },
    { name: "10.127.11.166", detail: "42:88:2f:e6:84:00 · host", color: "#8b5cf6" },
    { name: "10.1.1.10", detail: "Dell_4e:c1:a3 · host", color: "#10b981" },
    { name: "Broadcast", detail: "255.255.255.255 · broadc...", color: "#64748b" },
  ];

  const renderProtocolFlow = () => (
    <div style={{ display: "flex", flexDirection: "column", gap: 0 }}>
      {/* Sub-tabs */}
      <div style={{ display: "flex", gap: 0, marginBottom: 16 }}>
        {[{ id: "stats", label: "Protocol Stats", icon: "📊" }, { id: "flow", label: "Flow Diagram", icon: "⇄" }].map(t => (
          <button key={t.id} onClick={() => setProtoSubTab(t.id)}
            style={{
              padding: "8px 20px", fontSize: 12, fontWeight: protoSubTab === t.id ? 600 : 400,
              color: protoSubTab === t.id ? T.textBody : T.textFaint,
              background: protoSubTab === t.id ? T.surface : "transparent",
              border: protoSubTab === t.id ? `1px solid ${T.border}` : "1px solid transparent",
              borderBottom: protoSubTab === t.id ? `1px solid ${T.surface}` : `1px solid ${T.border}`,
              borderRadius: "8px 8px 0 0", cursor: "pointer", transition: "all 0.15s",
              marginBottom: -1, zIndex: protoSubTab === t.id ? 1 : 0,
            }}
          >{t.icon} {t.label}</button>
        ))}
        <div style={{ flex: 1, borderBottom: `1px solid ${T.border}` }} />
      </div>

      {protoSubTab === "stats" ? (
        <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
          {/* Top row: Bandwidth + Top Talkers */}
          <div style={{ display: "flex", gap: 14 }}>
            <Card style={{ flex: 1 }}>
              <SectionHeader title="Bandwidth by Protocol" />
              {/* ENHANCEMENT: bandwidth bars now use the shared BarRow-style hover
                  treatment and animate their fill on mount. */}
              {bandwidthData.map((d, i) => (
                <BandwidthRow key={i} d={d} />
              ))}
            </Card>
            <Card style={{ flex: 1 }}>
              <SectionHeader title="Top Source IPs" />
              {srcIPs.map((d, i) => <BarRow key={i} label={d.ip} value={d.count} max={46} total={116} color={T.accentBright} />)}
            </Card>
            <Card style={{ flex: 1 }}>
              <SectionHeader title="Top Destination IPs" />
              {dstIPs.map((d, i) => <BarRow key={i} label={d.ip} value={d.count} max={38} total={110} color="#8b5cf6" />)}
            </Card>
          </div>

          {/* Protocol Cards */}
          <div>
            <div style={{ fontSize: 12, fontWeight: 700, color: T.textBody, marginBottom: 10, letterSpacing: "0.04em", textTransform: "uppercase" }}>Protocol Breakdown</div>
            <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(155px, 1fr))", gap: 10 }}>
              {protocolCards.map((p, i) => <ProtocolCard key={i} {...p} />)}
            </div>
          </div>

          {/* Expandable analysis sections */}
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            {[
              { id: "tcp", label: "TCP Flags", count: "9 pkts" },
              { id: "icmp", label: "ICMP Types", count: "4 pkts" },
              { id: "arp", label: "ARP Analysis", count: "" },
              { id: "services", label: "Services", count: "2" },
            ].map(s => (
              <button key={s.id} onClick={() => toggleSection(s.id)}
                style={{
                  display: "flex", alignItems: "center", gap: 6,
                  padding: "8px 18px", borderRadius: 8,
                  background: expandedSections.includes(s.id) ? T.accent : T.surface,
                  border: expandedSections.includes(s.id) ? `1px solid ${T.accent}` : `1px solid ${T.border}`,
                  color: expandedSections.includes(s.id) ? "#fff" : T.accent,
                  fontSize: 12, fontWeight: 500, cursor: "pointer", transition: "all 0.15s",
                }}
              >
                <span style={{ display: "inline-block", transition: "transform 0.15s", transform: expandedSections.includes(s.id) ? "rotate(90deg)" : "none", fontSize: 9 }}>▶</span>
                {s.label}{s.count ? ` (${s.count})` : ""}
              </button>
            ))}
          </div>

          {/* Protocol filter tabs + table */}
          <div>
            <div style={{ display: "flex", gap: 6, marginBottom: 12 }}>
              {protoTabCounts.map(p => (
                <button key={p.name} onClick={() => setActiveProtoTab(p.name)}
                  style={{
                    display: "flex", alignItems: "center", gap: 6,
                    padding: "6px 14px", borderRadius: 6,
                    background: activeProtoTab === p.name ? T.accentSoft : T.surface,
                    border: activeProtoTab === p.name ? `1px solid ${T.accentSoftBorder}` : `1px solid ${T.border}`,
                    fontSize: 12, fontWeight: activeProtoTab === p.name ? 700 : 400,
                    color: activeProtoTab === p.name ? T.accentText : T.textMute,
                    cursor: "pointer", transition: "all 0.15s",
                  }}
                >
                  {p.name} <span style={{ background: activeProtoTab === p.name ? T.accentSoftBorder : T.surfaceInset, color: activeProtoTab === p.name ? T.accentText : T.textFaint, padding: "1px 6px", borderRadius: 4, fontSize: 10, fontWeight: 700, fontFamily: "'JetBrains Mono', monospace" }}>{p.count}</span>
                </button>
              ))}
            </div>

            <Card noPad>
              <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 11 }}>
                <thead>
                  <tr style={{ borderBottom: `2px solid ${T.borderStrong}` }}>
                    {["#", "SOURCE", "", "DEST", "LEN", "INFO"].map((h, i) => (
                      <th key={i} style={{ padding: "10px 14px", textAlign: "left", color: T.textMute, fontWeight: 700, fontSize: 9, textTransform: "uppercase", letterSpacing: "0.08em" }}>{h}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {(protoTableData[activeProtoTab] || []).map((row, i) => (
                    <tr key={i} style={{ borderBottom: `1px solid ${T.borderSubtle}`, transition: "background 0.1s" }}
                      onMouseEnter={e => e.currentTarget.style.background = T.rowHover}
                      onMouseLeave={e => e.currentTarget.style.background = "transparent"}
                    >
                      <td style={{ padding: "9px 14px", fontFamily: "'JetBrains Mono', monospace", color: T.textGhost, fontSize: 11 }}>{row.no}</td>
                      <td style={{ padding: "9px 14px", fontFamily: "'JetBrains Mono', monospace", color: T.srcCol, fontSize: 11 }}>{row.src}</td>
                      <td style={{ padding: "9px 4px", color: T.textFaint, fontSize: 11 }}>→</td>
                      <td style={{ padding: "9px 14px", fontFamily: "'JetBrains Mono', monospace", color: T.dstCol, fontSize: 11 }}>{row.dst}</td>
                      <td style={{ padding: "9px 14px", fontFamily: "'JetBrains Mono', monospace", color: T.textMute, fontSize: 11 }}>{row.len}</td>
                      <td style={{ padding: "9px 14px", color: T.textMute, fontSize: 10 }}>{row.info}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </Card>
          </div>
        </div>
      ) : (
        /* === Flow Diagram === */
        <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          <Card>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 10 }}>
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <span style={{ fontSize: 13, fontWeight: 700, color: T.textBody }}>⇄ FLOW SEQUENCE DIAGRAM</span>
                <span style={{ fontSize: 11, color: T.textMute }}>20 flows · 56 packets · 8 hosts · <span style={{ color: "#f59e0b" }}>2 idle columns collapsed</span></span>
              </div>
              <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                <span style={{ fontSize: 10, color: T.textFaint, fontWeight: 600 }}>IDENTIFY BY</span>
                {["Name", "IP", "MAC"].map((m, i) => (
                  <button key={m} style={{ padding: "4px 10px", borderRadius: 6, fontSize: 10, fontWeight: 600, cursor: "pointer", background: i === 0 ? T.accent : T.surfaceInput, color: i === 0 ? "#fff" : T.textMute, border: i === 0 ? `1px solid ${T.accent}` : `1px solid ${T.border}` }}>{m}</button>
                ))}
              </div>
            </div>
            <div style={{ display: "flex", gap: 6, marginTop: 12, flexWrap: "wrap" }}>
              {["Collapse repeats", "Group transactions", "Compact", "Expand idle (2)"].map((btn, i) => (
                <button key={i} style={{ padding: "5px 12px", borderRadius: 6, fontSize: 10, fontWeight: 500, cursor: "pointer", background: i === 2 ? T.textBody : T.surfaceInput, color: i === 2 ? T.surface : T.textSub, border: `1px solid ${T.border}` }}>{btn}</button>
              ))}
              <div style={{ flex: 1 }} />
              <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                <button style={{ padding: "3px 8px", borderRadius: 4, fontSize: 11, background: T.surfaceInput, border: `1px solid ${T.border}`, cursor: "pointer", color: T.textMute }}>−</button>
                <span style={{ fontSize: 10, color: T.textMute, fontFamily: "'JetBrains Mono', monospace" }}>132%</span>
                <button style={{ padding: "3px 8px", borderRadius: 4, fontSize: 11, background: T.surfaceInput, border: `1px solid ${T.border}`, cursor: "pointer", color: T.textMute }}>+</button>
                <button style={{ padding: "3px 8px", borderRadius: 4, fontSize: 10, fontWeight: 600, background: T.surfaceInput, border: `1px solid ${T.border}`, cursor: "pointer", color: T.textMute }}>Fit</button>
              </div>
            </div>
          </Card>

          <Card noPad style={{ overflow: "auto" }}>
            {/* Host columns header */}
            <div style={{ display: "flex", borderBottom: `2px solid ${T.borderStrong}`, position: "sticky", top: 0, background: T.surface, zIndex: 2 }}>
              <div style={{ width: 70, flexShrink: 0 }} />
              <div style={{ flex: 1, display: "flex" }}>
                {flowHosts.map((h, i) => (
                  <div key={i} style={{ flex: 1, display: "flex", flexDirection: "column", alignItems: "center", padding: "10px 4px", minWidth: 120 }}>
                    <div style={{ background: h.color, borderRadius: 6, padding: "6px 12px", width: "90%", textAlign: "center" }}>
                      <div style={{ color: "#fff", fontSize: 11, fontWeight: 700, whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>{h.name}</div>
                    </div>
                    <div style={{ fontSize: 8, color: T.textFaint, marginTop: 3, textAlign: "center", whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis", maxWidth: 110 }}>{h.detail}</div>
                  </div>
                ))}
              </div>
            </div>

            {/* Flow events */}
            {/* ENHANCEMENT: hovering a flow row highlights it (thicker line,
                dims the rest, tints the row) so individual exchanges can be
                traced through the noise. Arrowheads are now SVG polygons that
                scale with the highlight instead of CSS border triangles. */}
            <div style={{ position: "relative", padding: "0 0 20px" }}>
              {/* Vertical host lines */}
              <div style={{ position: "absolute", top: 0, bottom: 0, left: 70, right: 0, display: "flex", pointerEvents: "none" }}>
                {flowHosts.map((_, i) => (
                  <div key={i} style={{ flex: 1, display: "flex", justifyContent: "center" }}>
                    <div style={{ width: 1, height: "100%", background: T.border }} />
                  </div>
                ))}
              </div>

              {flowEvents.map((evt, i) => {
                const isHover = flowHover === i;
                const dimmed = flowHover != null && !isHover;
                return (
                  <div key={i}
                    onMouseEnter={() => setFlowHover(i)}
                    onMouseLeave={() => setFlowHover(null)}
                    style={{
                      display: "flex", alignItems: "center", height: 28, position: "relative",
                      background: isHover ? T.rowHover : "transparent",
                      opacity: dimmed ? 0.35 : 1,
                      transition: "opacity 0.12s, background 0.12s",
                      cursor: "default",
                    }}>
                    <div style={{ width: 70, flexShrink: 0, fontSize: 9, color: isHover ? T.textBody : T.textFaint, fontFamily: "'JetBrains Mono', monospace", textAlign: "right", paddingRight: 8, fontWeight: isHover ? 700 : 400 }}>{evt.time}</div>
                    <div style={{ flex: 1, display: "flex", position: "relative" }}>
                      {evt.style === "bullet" ? (
                        <div style={{ position: "absolute", left: `${(evt.from / (flowHosts.length - 1)) * 100}%`, transform: "translateX(-50%)", display: "flex", alignItems: "center", gap: 4 }}>
                          <div style={{ width: isHover ? 7 : 5, height: isHover ? 7 : 5, borderRadius: "50%", background: evt.color, transition: "all 0.12s" }} />
                          <span style={{ fontSize: 9, color: evt.color, fontWeight: isHover ? 700 : 600, whiteSpace: "nowrap" }}>{evt.label}</span>
                        </div>
                      ) : (
                        <div style={{ position: "absolute", left: `${(Math.min(evt.from, evt.to) / (flowHosts.length - 1)) * 100}%`, right: `${(1 - Math.max(evt.from, evt.to) / (flowHosts.length - 1)) * 100}%`, display: "flex", alignItems: "center", justifyContent: "center" }}>
                          <div style={{ position: "absolute", left: 0, right: 0, height: 1, borderTop: `${isHover ? 2.5 : 1.5}px ${evt.style === "dashed" ? "dashed" : evt.style === "dotted" ? "dotted" : "solid"} ${evt.color}`, transition: "border-width 0.12s" }} />
                          <span style={{ position: "relative", fontSize: isHover ? 9 : 8, color: evt.color, background: isHover ? T.rowHover : T.surface, padding: "0 4px", whiteSpace: "nowrap", fontWeight: isHover ? 700 : 500, transition: "all 0.12s" }}>{evt.label}</span>
                          <svg width={isHover ? 9 : 7} height={isHover ? 9 : 7} viewBox="0 0 8 8"
                            style={{ position: "absolute", right: evt.from < evt.to ? -1 : "auto", left: evt.from > evt.to ? -1 : "auto", transition: "all 0.12s", transform: evt.from > evt.to ? "rotate(180deg)" : "none" }}>
                            <polygon points="0,0 8,4 0,8 2,4" fill={evt.color} />
                          </svg>
                        </div>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          </Card>
        </div>
      )}
    </div>
  );

  // --- Anomaly Detection ---
  const severityCounts = { critical: 1, high: 1, medium: 2, low: 3 };

  const filteredAnomalies = anomalies.filter(a => {
    if (anomalyFilter !== "all" && a.severity !== anomalyFilter) return false;
    if (anomalySearch && !a.title.toLowerCase().includes(anomalySearch.toLowerCase()) && !a.desc.toLowerCase().includes(anomalySearch.toLowerCase())) return false;
    return true;
  });

  const renderAnomalyDetection = () => (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      {/* Severity count cards */}
      <div style={{ display: "flex", gap: 12 }}>
        {Object.entries(severityCounts).filter(([, v]) => v > 0).map(([level, count]) => (
          <div key={level} onClick={() => setAnomalyFilter(anomalyFilter === level ? "all" : level)}
            style={{
              padding: "14px 28px", borderRadius: 10, cursor: "pointer",
              border: `1.5px solid ${anomalyFilter === level ? T.sev[level] : T.border}`,
              background: anomalyFilter === level ? `${T.sev[level]}10` : T.surface,
              textAlign: "center", transition: "all 0.15s",
              boxShadow: anomalyFilter === level ? `0 2px 8px ${T.sev[level]}25` : T.shadowSm,
            }}
          >
            <div style={{ display: "flex", alignItems: "center", justifyContent: "center", gap: 7 }}>
              <SeverityGlyph level={level} size={11} />
              <span style={{ fontSize: 26, fontWeight: 700, color: T.sev[level], fontFamily: "'JetBrains Mono', monospace", lineHeight: 1 }}>{count}</span>
            </div>
            <div style={{ fontSize: 9, fontWeight: 700, color: T.sev[level], textTransform: "uppercase", letterSpacing: "0.1em", marginTop: 5 }}>{level}</div>
          </div>
        ))}
      </div>

      {/* Filter bar */}
      <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
        <span style={{ fontSize: 11, fontWeight: 600, color: T.textMute }}>Filter:</span>
        {["all", "critical", "high", "medium", "low"].map(level => (
          <button key={level} onClick={() => setAnomalyFilter(level)}
            style={{
              display: "flex", alignItems: "center", gap: 5,
              padding: "4px 12px", borderRadius: 20, fontSize: 11, fontWeight: 500, cursor: "pointer",
              background: anomalyFilter === level ? (level === "all" ? T.accent : T.sev[level]) : T.surface,
              color: anomalyFilter === level ? "#fff" : T.textMute,
              border: anomalyFilter === level ? "1px solid transparent" : `1px solid ${T.border}`,
              transition: "all 0.15s", textTransform: "capitalize",
            }}
          >
            {level !== "all" && (anomalyFilter === level
              ? <span style={{ display: "flex" }}><svg width="8" height="8" viewBox="0 0 10 10">{level === "critical" ? <path d="M5 0.5 L9.5 5 L5 9.5 L0.5 5 Z" fill="#fff" /> : level === "high" ? <path d="M5 1 L9.4 9 L0.6 9 Z" fill="#fff" /> : level === "medium" ? <rect x="1.2" y="1.2" width="7.6" height="7.6" rx="1" fill="#fff" /> : <circle cx="5" cy="5" r="4.2" fill="#fff" />}</svg></span>
              : <SeverityGlyph level={level} size={8} />)}
            {level === "all" ? "All" : level}
          </button>
        ))}

        <span style={{ fontSize: 11, fontWeight: 600, color: T.textMute, marginLeft: 8 }}>Layer:</span>
        <select style={{ padding: "4px 8px", borderRadius: 6, border: `1px solid ${T.border}`, fontSize: 11, color: T.textSub, background: T.surface, cursor: "pointer" }}>
          <option>All Layers</option><option>L2</option><option>L3</option><option>L3-L7</option><option>Cross-Layer</option>
        </select>
        <select style={{ padding: "4px 8px", borderRadius: 6, border: `1px solid ${T.border}`, fontSize: 11, color: T.textSub, background: T.surface, cursor: "pointer" }}>
          <option>All Categories</option><option>ARP</option><option>IP</option><option>ICMP</option>
        </select>

        <div style={{ flex: 1 }} />
        <input value={anomalySearch} onChange={e => setAnomalySearch(e.target.value)}
          placeholder="Search findings..."
          style={{ padding: "5px 12px", borderRadius: 6, border: `1px solid ${T.border}`, fontSize: 11, width: 180, outline: "none", transition: "border-color 0.15s", background: T.surface, color: T.textBody }}
          onFocus={e => e.target.style.borderColor = T.accent}
          onBlur={e => e.target.style.borderColor = T.border}
        />
      </div>

      {/* Anomaly cards */}
      <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
        {filteredAnomalies.map((a, i) => {
          const origIdx = anomalies.indexOf(a);
          const isLoading = explainLoading === origIdx;
          const isOpen = explainOpen === origIdx;
          return (
            <div key={i} style={{
              background: T.surface, borderRadius: 10,
              padding: "14px 18px",
              border: `1px solid ${T.borderSubtle}`,
              borderLeft: `4px solid ${T.sev[a.severity]}`,
              boxShadow: T.shadowSm,
              transition: "box-shadow 0.15s",
            }}
              onMouseEnter={e => e.currentTarget.style.boxShadow = T.shadowMd}
              onMouseLeave={e => e.currentTarget.style.boxShadow = T.shadowSm}
            >
              <div style={{ display: "flex", alignItems: "flex-start", gap: 12 }}>
                {/* ENHANCEMENT: shape glyph replaces the plain dot — severity
                    is legible without color perception. */}
                <div style={{ marginTop: 4, flexShrink: 0 }}><SeverityGlyph level={a.severity} size={11} /></div>

                {/* Content */}
                <div style={{ flex: 1 }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                    <span style={{ background: T.sev[a.severity], color: "#fff", fontSize: 9, padding: "2px 8px", borderRadius: 4, fontWeight: 700, textTransform: "uppercase", letterSpacing: "0.05em" }}>{a.severity}</span>
                    {a.tags && a.tags.map((t, j) => (
                      <span key={j} style={{ background: T.accentSoft, color: T.accentText, fontSize: 9, padding: "2px 7px", borderRadius: 4, fontWeight: 600 }}>{t}</span>
                    ))}
                    <span style={{ fontSize: 13, fontWeight: 600, color: T.textBody }}>{a.title}</span>
                  </div>
                  <div style={{ fontSize: 11, color: T.textMute, marginTop: 5, lineHeight: 1.4 }}>{a.desc}</div>
                </div>

                {/* ENHANCEMENT: "Explain" now expands inline with a loading
                    state instead of implying navigation elsewhere. */}
                <button onClick={() => handleExplain(origIdx)} disabled={isLoading} style={{
                  display: "flex", alignItems: "center", gap: 5, flexShrink: 0,
                  padding: "5px 12px", borderRadius: 6, fontSize: 11, fontWeight: 500, cursor: isLoading ? "wait" : "pointer",
                  background: isOpen ? T.accentSoft : T.surfaceAlt,
                  border: `1px solid ${isOpen ? T.accentSoftBorder : T.border}`,
                  color: isOpen ? T.accentText : T.textSub,
                  transition: "all 0.15s", whiteSpace: "nowrap",
                }}
                  onMouseEnter={e => { if (!isOpen) { e.currentTarget.style.borderColor = T.accent; e.currentTarget.style.color = T.accent; } }}
                  onMouseLeave={e => { if (!isOpen) { e.currentTarget.style.borderColor = T.border; e.currentTarget.style.color = T.textSub; } }}
                >
                  {isLoading ? (
                    <>
                      <svg className="ni-spinner" width="12" height="12" viewBox="0 0 24 24" fill="none" stroke={T.accent} strokeWidth="3" strokeLinecap="round"><path d="M12 2a10 10 0 019.54 7" /></svg>
                      Analyzing…
                    </>
                  ) : (
                    <>🤖 {isOpen ? "Hide" : "Explain"}</>
                  )}
                </button>
              </div>

              {/* Inline AI explanation */}
              {isOpen && (
                <div className="ni-fade" style={{
                  marginTop: 12, marginLeft: 23,
                  background: T.surfaceAlt, border: `1px solid ${T.borderSubtle}`,
                  borderRadius: 8, padding: "12px 14px",
                  fontSize: 11.5, color: T.textSub, lineHeight: 1.6,
                }}>
                  <div style={{ display: "flex", alignItems: "center", gap: 6, marginBottom: 6 }}>
                    <span style={{ fontSize: 9, fontWeight: 700, color: T.accentText, letterSpacing: "0.08em", textTransform: "uppercase" }}>AI Analysis</span>
                    <span style={{ fontSize: 9, color: T.textFaint, fontFamily: "'JetBrains Mono', monospace" }}>llama3.2 · confidence: heuristic</span>
                  </div>
                  {anomalyExplanations[origIdx] || "No detailed analysis available for this finding."}
                </div>
              )}
            </div>
          );
        })}
        {filteredAnomalies.length === 0 && (
          /* ENHANCEMENT: empty state now offers a way out instead of dead text. */
          <div style={{ textAlign: "center", padding: 40 }}>
            <div style={{ fontSize: 24, marginBottom: 8 }}>🔍</div>
            <div style={{ color: T.textSub, fontSize: 13, fontWeight: 600 }}>No findings match the current filters</div>
            <div style={{ color: T.textFaint, fontSize: 11, marginTop: 4 }}>Try widening severity or clearing your search.</div>
            <button onClick={() => { setAnomalyFilter("all"); setAnomalySearch(""); }}
              style={{ marginTop: 12, background: T.accent, border: "none", borderRadius: 6, padding: "6px 16px", fontSize: 11, color: "#fff", fontWeight: 600, cursor: "pointer" }}>
              Clear filters
            </button>
          </div>
        )}
      </div>
    </div>
  );

  // --- Packet Summary ---
  const packetRows = [
    { no: 1, time: "0.0000", src: "134.141.23.210:507...", dst: "10.127.11.166:22", proto: "TCP", len: 70, info: "VLAN4094 50767 → 22 [ACK] Seq=0 Ack=864769982 Win=2047 Len=0", vlan: "v4094" },
    { no: 2, time: "0.1109", src: "134.141.23.210:507...", dst: "10.127.11.166:22", proto: "TCP", len: 70, info: "VLAN4094 50767 → 22 [ACK] Seq=0 Ack=864770158 Win=2046 Len=0", vlan: "v4094" },
    { no: 3, time: "0.1110", src: "134.141.23.210:507...", dst: "10.127.11.166:22", proto: "SSH", len: 118, info: "VLAN4094 [ACK|PSH] SSH Message 139", vlan: "v4094" },
    { no: 4, time: "0.1549", src: "10.127.11.166:22", dst: "134.141.23.210:50767", proto: "TCP", len: 70, info: "VLAN4094 22 → 50767 [ACK] Seq=0 Ack=48 Win=501 Len=0", vlan: "v4094" },
    { no: 5, time: "0.4148", src: "134.141.23.210:507...", dst: "10.127.11.166:22", proto: "SSH", len: 118, info: "VLAN4094 [ACK|PSH] SSH Message 215", vlan: "v4094" },
    { no: 6, time: "0.4149", src: "10.127.11.166:22", dst: "134.141.23.210:50767", proto: "TCP", len: 70, info: "VLAN4094 22 → 50767 [ACK] Seq=0 Ack=96 Win=501 Len=0", vlan: "v4094" },
    { no: 7, time: "0.6773", src: "10.1.1.10", dst: "10.1.1.1", proto: "ARP", len: 64, info: "VLAN123 [REQUEST] ARP Who has 10.1.1.1? Tell 10.1.1.10", vlan: "v123" },
    { no: 8, time: "1.2175", src: "10.127.11.166", dst: "134.141.23.210", proto: "ICMP", len: 54, info: "VLAN4094 ICMP Echo Request 10.127.11.166 → 134.141.23.210 (code=0 ttl=64) id=0x0021 seq...", vlan: "v4094" },
    { no: 9, time: "1.4789", src: "134.141.23.210", dst: "10.127.11.166", proto: "ICMP", len: 64, info: "VLAN4094 ICMP Echo Reply 134.141.23.210 → 10.127.11.166 (code=0 ttl=58) id=0x0021 seq=3...", vlan: "v4094" },
    { no: 10, time: "1.6841", src: "10.1.1.10", dst: "10.1.1.1", proto: "ARP", len: 64, info: "VLAN123 [REQUEST] ARP Who has 10.1.1.1? Tell 10.1.1.10", vlan: "v123" },
    { no: 11, time: "2.2641", src: "10.127.11.254", dst: "10.127.11.151", proto: "ARP", len: 64, info: "VLAN4094 [REQUEST] ARP Who has 10.127.11.151? Tell 10.127.11.254", vlan: "v4094" },
    { no: 12, time: "2.7634", src: "10.127.11.254", dst: "10.127.11.151", proto: "ARP", len: 64, info: "VLAN4094 [REQUEST] ARP Who has 10.127.11.151? Tell 10.127.11.254", vlan: "v4094" },
    { no: 13, time: "2.8870", src: "00:e0:2b:00:00:01", dst: "00:e0:2b:00:00:00", proto: "EDP", len: 358, info: "EDP — Extreme Discovery Protocol [Stack] slot/port 0/8 v34.1.0.255", vlan: "v" },
    { no: 14, time: "3.0873", src: "00:e0:2b:00:00:01", dst: "00:e0:2b:00:00:00", proto: "EDP", len: 350, info: "EDP — Extreme Discovery Protocol [Stack] slot/port 1/0 v34.1.0.255", vlan: "v" },
    { no: 15, time: "3.1376", src: "00:e0:2b:00:00:01", dst: "00:e0:2b:00:00:00", proto: "EDP", len: 358, info: "EDP — Extreme Discovery Protocol [Stack] slot/port 0/0 v34.1.0.255", vlan: "v" },
    { no: 16, time: "3.2634", src: "10.127.11.254", dst: "10.127.11.151", proto: "ARP", len: 64, info: "[REQUEST] ARP Who has 10.127.11.151? Tell 10.127.11.254", vlan: "v4094" },
    { no: 17, time: "3.2880", src: "00:e0:2b:00:00:01", dst: "00:e0:2b:00:00:00", proto: "EDP", len: 350, info: "EDP — Extreme Discovery Protocol [Stack] slot/port 2/47 v34.1.0.255", vlan: "v" },
  ];

  const protoFilterButtons = ["EDP", "ARP", "TCP", "SSH", "ICMP", "DHCP", "OSPF"];
  const getProtoColor = (name) => {
    const map = { TCP: "#a855f7", SSH: "#0ea5e9", ARP: "#f59e0b", ICMP: "#ef4444", EDP: "#10b981", DHCP: "#6366f1", OSPF: "#14b8a6", RADIUS: "#ec4899", EAPoL: "#8b5cf6", NBNS: "#0ea5e9", NTP: "#84cc16", DNS: "#3b82f6" };
    return map[name] || "#94a3b8";
  };

  const filteredPackets = packetRows.filter(row => {
    if (activeProtoFilters.length > 0 && !activeProtoFilters.includes(row.proto)) return false;
    if (pktFilter) {
      const q = pktFilter.toLowerCase();
      return row.src.toLowerCase().includes(q) || row.dst.toLowerCase().includes(q) || row.proto.toLowerCase().includes(q) || row.info.toLowerCase().includes(q) || row.vlan.toLowerCase().includes(q);
    }
    return true;
  });

  // ENHANCEMENT: column sorting — numeric-aware, toggling asc/desc; clicking
  // a third time clears the sort back to capture order.
  const sortedPackets = useMemo(() => {
    if (!sortKey) return filteredPackets;
    const numeric = ["no", "time", "len"].includes(sortKey);
    const arr = [...filteredPackets].sort((a, b) => {
      const av = numeric ? parseFloat(a[sortKey]) : String(a[sortKey]).toLowerCase();
      const bv = numeric ? parseFloat(b[sortKey]) : String(b[sortKey]).toLowerCase();
      if (av < bv) return sortDir === "asc" ? -1 : 1;
      if (av > bv) return sortDir === "asc" ? 1 : -1;
      return 0;
    });
    return arr;
  }, [filteredPackets, sortKey, sortDir]);

  const handleSort = (key) => {
    if (!key) return;
    if (sortKey !== key) { setSortKey(key); setSortDir("asc"); }
    else if (sortDir === "asc") setSortDir("desc");
    else { setSortKey(null); setSortDir("asc"); }
  };

  const toggleProtoFilter = (proto) => {
    setActiveProtoFilters(prev => prev.includes(proto) ? prev.filter(p => p !== proto) : [...prev, proto]);
  };

  const packetColumns = [
    { key: "no", label: "#" }, { key: "time", label: "TIME (S)" }, { key: "src", label: "SOURCE" },
    { key: "dst", label: "DESTINATION" }, { key: "proto", label: "PROTOCOL" }, { key: "len", label: "LENGTH" },
    { key: null, label: "INFO" }, { key: "vlan", label: "VLAN" },
  ];

  const renderPacketSummary = () => (
    <div style={{ display: "flex", flexDirection: "column", gap: 0, height: "calc(100vh - 160px)" }}>
      {/* Filter bar */}
      <Card style={{ borderRadius: "10px 10px 0 0", padding: "10px 16px", marginBottom: 0, position: "relative", zIndex: 3 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <div style={{ flex: 1, display: "flex", alignItems: "center", background: T.surfaceInput, borderRadius: 6, padding: "0 12px", border: `1px solid ${T.border}`, transition: "border-color 0.15s" }}>
            <span style={{ fontSize: 11, color: T.textFaint, fontWeight: 600, marginRight: 8, flexShrink: 0 }}>Filter:</span>
            {/* ENHANCEMENT: placeholder cycles through concrete syntax examples. */}
            <input
              ref={pktFilterRef}
              value={pktFilter}
              onChange={e => setPktFilter(e.target.value)}
              placeholder={filterPlaceholders[placeholderIdx]}
              style={{ flex: 1, border: "none", background: "transparent", padding: "7px 0", fontSize: 11, outline: "none", color: T.textBody, fontFamily: "'JetBrains Mono', monospace" }}
            />
            <span style={{ fontSize: 9, color: T.textGhost, fontFamily: "'JetBrains Mono', monospace", flexShrink: 0, border: `1px solid ${T.border}`, borderRadius: 4, padding: "1px 5px" }} title="Press / anywhere to focus">/</span>
          </div>
          <button onClick={() => { setPktFilter(""); setActiveProtoFilters([]); setSortKey(null); }}
            style={{ background: T.surfaceInput, border: `1px solid ${T.border}`, borderRadius: 6, padding: "5px 12px", fontSize: 10, color: T.textMute, fontWeight: 600, cursor: "pointer", whiteSpace: "nowrap" }}>Clear</button>
          <button style={{ background: T.surfaceInput, border: `1px solid ${T.border}`, borderRadius: 6, padding: "5px 8px", fontSize: 12, color: "#f59e0b", cursor: "pointer" }}>★</button>
          {/* ENHANCEMENT: ? toggles a filter-syntax cheatsheet popover. */}
          <button onClick={() => setCheatsheetOpen(o => !o)} title="Filter syntax"
            style={{ background: cheatsheetOpen ? T.accentSoft : T.surfaceInput, border: `1px solid ${cheatsheetOpen ? T.accentSoftBorder : T.border}`, borderRadius: 6, padding: "5px 8px", cursor: "pointer", color: cheatsheetOpen ? T.accentText : T.textMute, display: "flex", alignItems: "center" }}>
            <Icon d={Icons.help} size={13} />
          </button>
          <div style={{ width: 1, height: 20, background: T.border }} />
          {protoFilterButtons.map(proto => {
            const active = activeProtoFilters.includes(proto);
            return (
              <button key={proto} onClick={() => toggleProtoFilter(proto)}
                style={{
                  background: active ? getProtoColor(proto) : T.surfaceInput,
                  border: active ? `1px solid ${getProtoColor(proto)}` : `1px solid ${T.border}`,
                  borderRadius: 6, padding: "4px 10px", fontSize: 10, fontWeight: 600, cursor: "pointer",
                  color: active ? "#fff" : T.textMute, transition: "all 0.15s", letterSpacing: "0.03em",
                }}
              >{proto}</button>
            );
          })}
        </div>
        {cheatsheetOpen && (
          <div className="ni-fade" style={{
            position: "absolute", top: "calc(100% + 6px)", left: 16, zIndex: 20,
            background: T.surface, border: `1px solid ${T.border}`, borderRadius: 10,
            boxShadow: T.shadowLg, padding: "12px 16px", minWidth: 320,
          }}>
            <div style={{ fontSize: 10, fontWeight: 700, color: T.textFaint, textTransform: "uppercase", letterSpacing: "0.08em", marginBottom: 8 }}>Filter syntax</div>
            {filterCheatsheet.map((r, i) => (
              <div key={i} style={{ display: "flex", gap: 14, fontSize: 11, lineHeight: 2 }}>
                <code style={{ fontFamily: "'JetBrains Mono', monospace", color: T.accentText, width: 130, flexShrink: 0 }}>{r.syntax}</code>
                <span style={{ color: T.textMute }}>{r.desc}</span>
              </div>
            ))}
            <div style={{ fontSize: 10, color: T.textGhost, marginTop: 8, borderTop: `1px solid ${T.borderSubtle}`, paddingTop: 8 }}>
              Shortcuts: <b>/</b> focus filter · <b>?</b> this cheatsheet · <b>1–6</b> switch tabs · <b>Esc</b> dismiss · <b>d</b> dark mode
            </div>
          </div>
        )}
      </Card>

      {/* Packet table */}
      <div style={{ flex: 1, background: T.surface, overflow: "auto", borderLeft: `1px solid ${T.borderSubtle}`, borderRight: `1px solid ${T.borderSubtle}` }}>
        <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 11 }}>
          <thead>
            <tr style={{ borderBottom: `2px solid ${T.borderStrong}` }}>
              {/* ENHANCEMENT: sortable headers with ▲▼ indicators. */}
              {packetColumns.map((col, i) => (
                <th key={i} onClick={() => handleSort(col.key)} style={{
                  padding: "8px 12px", textAlign: "left", color: sortKey === col.key ? T.accentText : T.textMute, fontWeight: 700, fontSize: 9,
                  textTransform: "uppercase", letterSpacing: "0.08em", position: "sticky", top: 0, background: T.surface, zIndex: 1,
                  borderBottom: `2px solid ${sortKey === col.key ? T.accent : T.borderStrong}`, whiteSpace: "nowrap",
                  cursor: col.key ? "pointer" : "default", userSelect: "none", transition: "color 0.15s",
                }}>
                  {col.label}
                  {col.key && (
                    <span style={{ marginLeft: 4, fontSize: 8, opacity: sortKey === col.key ? 1 : 0.35 }}>
                      {sortKey === col.key ? (sortDir === "asc" ? "▲" : "▼") : "▲▼"}
                    </span>
                  )}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {sortedPackets.map((row, i) => {
              const isSelected = selectedRow === row.no;
              return (
                <tr key={i}
                  onClick={() => setSelectedRow(isSelected ? null : row.no)}
                  style={{
                    borderBottom: `1px solid ${T.borderSubtle}`, cursor: "pointer", transition: "background 0.1s",
                    background: isSelected ? T.selectedRow : "transparent",
                    boxShadow: isSelected ? `inset 3px 0 0 ${T.accent}` : "none",
                  }}
                  onMouseEnter={e => { if (!isSelected) e.currentTarget.style.background = T.rowHover; }}
                  onMouseLeave={e => { if (!isSelected) e.currentTarget.style.background = "transparent"; }}
                >
                  <td style={{ padding: "7px 12px", fontFamily: "'JetBrains Mono', monospace", color: T.textGhost, fontSize: 11 }}>{row.no}</td>
                  <td style={{ padding: "7px 12px", fontFamily: "'JetBrains Mono', monospace", color: T.textMute, fontSize: 11 }}>{row.time}</td>
                  <td style={{ padding: "7px 12px", fontFamily: "'JetBrains Mono', monospace", color: T.textBody, fontSize: 11 }}>{row.src}</td>
                  <td style={{ padding: "7px 12px", fontFamily: "'JetBrains Mono', monospace", color: T.textBody, fontSize: 11 }}>{row.dst}</td>
                  <td style={{ padding: "7px 12px" }}>
                    <span style={{ background: getProtoColor(row.proto), color: "#fff", fontSize: 9, padding: "2px 8px", borderRadius: 4, fontWeight: 700, letterSpacing: "0.03em" }}>{row.proto}</span>
                  </td>
                  <td style={{ padding: "7px 12px", fontFamily: "'JetBrains Mono', monospace", color: T.textMute, fontSize: 11 }}>{row.len}</td>
                  <td style={{ padding: "7px 12px", color: T.textMute, fontSize: 10, maxWidth: 420, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
                    {row.info.startsWith("VLAN") ? (
                      <><span style={{ background: T.vlanBadge, color: "#fff", fontSize: 8, padding: "1px 5px", borderRadius: 3, fontWeight: 700, marginRight: 5, letterSpacing: "0.02em" }}>{row.info.split(" ")[0]}</span>{row.info.slice(row.info.indexOf(" ") + 1)}</>
                    ) : row.info}
                  </td>
                  <td style={{ padding: "7px 12px", fontFamily: "'JetBrains Mono', monospace", color: T.textFaint, fontSize: 10 }}>{row.vlan}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {/* ENHANCEMENT: empty state with a clear recovery action. */}
        {sortedPackets.length === 0 && (
          <div style={{ textAlign: "center", padding: 48 }}>
            <div style={{ fontSize: 24, marginBottom: 8 }}>📭</div>
            <div style={{ color: T.textSub, fontSize: 13, fontWeight: 600 }}>No packets match this filter</div>
            <div style={{ color: T.textFaint, fontSize: 11, marginTop: 4 }}>Check the syntax (press <b>?</b> for a cheatsheet) or clear it below.</div>
            <button onClick={() => { setPktFilter(""); setActiveProtoFilters([]); }}
              style={{ marginTop: 12, background: T.accent, border: "none", borderRadius: 6, padding: "6px 16px", fontSize: 11, color: "#fff", fontWeight: 600, cursor: "pointer" }}>
              Clear filters
            </button>
          </div>
        )}
      </div>

      {/* Bottom inspection panel */}
      <div style={{ background: T.surface, borderTop: `2px solid ${T.borderStrong}`, borderRadius: "0 0 10px 10px", boxShadow: "0 -1px 3px rgba(0,0,0,0.04)", flexShrink: 0 }}>
        {/* Tabs */}
        <div style={{ display: "flex", alignItems: "center", padding: "0 16px", borderBottom: `1px solid ${T.borderSubtle}` }}>
          {[
            { id: "tree", label: "Packet Tree", icon: "▶" },
            { id: "hex", label: "Hex Dump", icon: "○" },
            { id: "ai", label: "Ask AI", icon: "🤖" },
          ].map(t => (
            <button key={t.id} onClick={() => setInspectTab(t.id)}
              style={{
                display: "flex", alignItems: "center", gap: 5, padding: "10px 16px",
                background: "none", border: "none", cursor: "pointer",
                fontSize: 12, fontWeight: inspectTab === t.id ? 600 : 400,
                color: inspectTab === t.id ? T.accent : T.textFaint,
                borderBottom: inspectTab === t.id ? `2px solid ${T.accent}` : "2px solid transparent",
                transition: "all 0.15s",
              }}
            ><span style={{ fontSize: 11 }}>{t.icon}</span> {t.label}</button>
          ))}
          {selectedRow && (
            <span style={{ marginLeft: "auto", fontSize: 10, color: T.textFaint, fontFamily: "'JetBrains Mono', monospace" }}>frame #{selectedRow} · Esc to deselect</span>
          )}
        </div>
        {/* Panel content */}
        <div style={{ padding: "12px 16px", minHeight: 100 }}>
          {selectedRow ? (
            inspectTab === "tree" ? (
              <div className="ni-fade" style={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 11, color: T.textBody, lineHeight: 1.8 }}>
                {(() => {
                  const pkt = packetRows.find(r => r.no === selectedRow);
                  return pkt ? (
                    <>
                      <div>▶ <span style={{ color: T.accent, fontWeight: 600 }}>Frame {pkt.no}</span>: {pkt.len} bytes on wire</div>
                      <div style={{ paddingLeft: 16 }}>▶ <span style={{ color: "#0ea5e9" }}>Ethernet II</span>, Src: {pkt.src.split(":")[0]}, Dst: {pkt.dst.split(":")[0]}</div>
                      <div style={{ paddingLeft: 16 }}>▶ <span style={{ color: "#10b981" }}>{pkt.proto}</span> {pkt.info.slice(0, 60)}</div>
                      {pkt.vlan !== "v" && <div style={{ paddingLeft: 16 }}>▶ <span style={{ color: "#f59e0b" }}>802.1Q</span> VLAN: {pkt.vlan}</div>}
                    </>
                  ) : null;
                })()}
              </div>
            ) : inspectTab === "hex" ? (
              <div className="ni-fade" style={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 10, color: T.textMute, lineHeight: 1.7 }}>
                <div>0000 &nbsp; 00 e0 2b 00 00 01 00 e0 &nbsp; 2b 00 00 00 81 00 10 02 &nbsp; ..+.....+.......</div>
                <div>0010 &nbsp; 00 bb 00 04 01 00 01 06 &nbsp; 00 01 00 e0 2b 3f a9 93 &nbsp; ............+?..</div>
                <div>0020 &nbsp; 00 00 00 00 00 00 00 00 &nbsp; 99 03 00 20 00 00 00 0c &nbsp; ........... ....</div>
                <div>0030 &nbsp; 00 00 00 00 00 00 00 00 &nbsp; 00 00 00 00 00 00 00 00 &nbsp; ................</div>
              </div>
            ) : (
              <div className="ni-fade" style={{ fontSize: 12, color: T.textMute }}>
                <div style={{ marginBottom: 8 }}>Analyzing packet #{selectedRow}...</div>
                <div style={{ background: T.surfaceAlt, borderRadius: 6, padding: 12, fontSize: 11, border: `1px solid ${T.border}` }}>
                  {(() => {
                    const pkt = packetRows.find(r => r.no === selectedRow);
                    return pkt ? `This ${pkt.proto} packet from ${pkt.src} to ${pkt.dst} (${pkt.len} bytes) appears to be a standard ${pkt.proto.toLowerCase()} exchange. ${pkt.proto === "ARP" ? "This is an ARP request — check if a response was received." : pkt.proto === "ICMP" ? "ICMP echo request — verify if a reply followed." : "No anomalies detected in this packet."}` : "";
                  })()}
                </div>
              </div>
            )
          ) : (
            <div style={{ color: T.textFaint, fontSize: 12, display: "flex", alignItems: "center", gap: 6 }}>
              <span style={{ fontSize: 14 }}>←</span> Select a packet row to inspect its layers, hex, or ask the AI about it
            </div>
          )}
        </div>
      </div>
    </div>
  );

  // ENHANCEMENT: placeholder tabs now explain what's coming and give a CTA
  // instead of an empty card.
  const renderPlaceholder = (title, desc, emoji, cta) => (
    <Card style={{ textAlign: "center", padding: 48 }}>
      <div style={{ fontSize: 32, marginBottom: 10 }}>{emoji}</div>
      <div style={{ fontSize: 18, fontWeight: 600, color: T.textBody }}>{title}</div>
      <div style={{ fontSize: 12, color: T.textFaint, marginTop: 8, maxWidth: 380, marginLeft: "auto", marginRight: "auto", lineHeight: 1.5 }}>{desc}</div>
      {cta && (
        <button style={{ marginTop: 16, background: T.accentSoft, border: `1px solid ${T.accentSoftBorder}`, borderRadius: 8, padding: "8px 18px", fontSize: 11, color: T.accentText, fontWeight: 700, cursor: "pointer" }}>{cta}</button>
      )}
    </Card>
  );

  const renderContent = () => {
    switch (activeTab) {
      case "overview": return renderOverview();
      case "packet": return renderPacketSummary();
      case "protocol": return renderProtocolFlow();
      case "anomaly": return renderAnomalyDetection();
      case "trap": return renderPlaceholder("Trap Analysis", "SNMP trap event timeline and correlation engine. Upload a Trap CSV from the top bar to populate this view with trap events correlated against capture anomalies.", "🧪", "Upload Trap CSV");
      case "terminal": return renderPlaceholder("Terminal", "CLI access for live switch commands and diagnostics. Connects through the exos-mcp-server configured in the AI Analyst drawer.", "💻", "Connect to 10.127.11.166");
      default: return renderOverview();
    }
  };

  const currentNav = navItems.find(n => n.id === activeTab);

  return (
    <ThemeContext.Provider value={T}>
      <GlobalStyles dark={darkMode} />
      <div style={{ display: "flex", height: "100vh", fontFamily: "'Inter', -apple-system, sans-serif", background: T.appBg, overflow: "hidden", colorScheme: darkMode ? "dark" : "light" }}>
        {/* ===== SIDEBAR ===== */}
        <div style={{
          width: sidebarCollapsed ? 60 : 220, minWidth: sidebarCollapsed ? 60 : 220,
          background: T.surface,
          borderRight: `1px solid ${T.border}`,
          display: "flex", flexDirection: "column", transition: "all 0.25s ease", overflow: "hidden", flexShrink: 0,
        }}>
          {/* Logo */}
          <div style={{ padding: sidebarCollapsed ? "20px 12px" : "20px 20px", borderBottom: `1px solid ${T.borderSubtle}`, display: "flex", alignItems: "center", gap: 12, cursor: "pointer" }}
            onClick={() => setSidebarCollapsed(!sidebarCollapsed)}>
            <div style={{ width: 40, height: 40, borderRadius: 12, background: T.accentGrad, display: "flex", alignItems: "center", justifyContent: "center", flexShrink: 0, boxShadow: "0 2px 8px rgba(99,102,241,0.25)" }}>
              <span style={{ fontSize: 20 }}>🔬</span>
            </div>
            {!sidebarCollapsed && (
              <div>
                <div style={{ color: T.textBody, fontSize: 15, fontWeight: 700, lineHeight: 1.2 }}>AI Network</div>
                <div style={{ color: T.textFaint, fontSize: 11, fontWeight: 500 }}>Analyzer</div>
              </div>
            )}
          </div>

          {/* Nav section label */}
          {!sidebarCollapsed && <div style={{ padding: "16px 20px 8px", fontSize: 9, fontWeight: 700, color: T.textFaint, textTransform: "uppercase", letterSpacing: "0.12em" }}>Network Insights</div>}

          {/* Nav items */}
          <div style={{ flex: 1, padding: "4px 10px", display: "flex", flexDirection: "column", gap: 2 }}>
            {navItems.map((item, navIdx) => {
              const active = activeTab === item.id;
              return (
                <button key={item.id} onClick={() => setActiveTab(item.id)} title={`${item.label} (${navIdx + 1})`}
                  style={{
                    display: "flex", alignItems: "center", gap: 10,
                    padding: sidebarCollapsed ? "12px 14px" : "10px 14px",
                    borderRadius: 10, border: "none", cursor: "pointer", textAlign: "left", width: "100%",
                    background: active ? T.navActiveBg : "transparent",
                    color: active ? T.accentText : T.textMute,
                    fontSize: 13, fontWeight: active ? 600 : 400,
                    transition: "all 0.15s ease",
                    boxShadow: active ? "0 1px 3px rgba(99,102,241,0.1)" : "none",
                  }}
                  onMouseEnter={e => { if (!active) e.currentTarget.style.background = T.rowHover; }}
                  onMouseLeave={e => { if (!active) e.currentTarget.style.background = active ? T.navActiveBg : "transparent"; }}
                >
                  <span style={{ fontSize: 16, width: 22, textAlign: "center", flexShrink: 0 }}>{item.emoji}</span>
                  {!sidebarCollapsed && <span style={{ flex: 1 }}>{item.label}</span>}
                  {/* ENHANCEMENT: keyboard shortcut hint on the active nav item */}
                  {!sidebarCollapsed && active && (
                    <span style={{ fontSize: 9, fontFamily: "'JetBrains Mono', monospace", color: T.accentText, opacity: 0.55, border: `1px solid ${T.accentSoftBorder}`, borderRadius: 4, padding: "0 4px" }}>{navIdx + 1}</span>
                  )}
                </button>
              );
            })}
          </div>

          {/* Sidebar footer */}
          <div style={{ padding: "12px 10px", borderTop: `1px solid ${T.borderSubtle}` }}>
            <button style={{
              display: "flex", alignItems: "center", justifyContent: sidebarCollapsed ? "center" : "flex-start", gap: 8,
              width: "100%", padding: "10px 14px", borderRadius: 10,
              background: T.accentGrad, border: "none",
              color: "#fff", fontSize: 12, fontWeight: 600, cursor: "pointer",
              boxShadow: "0 2px 8px rgba(99,102,241,0.25)", transition: "all 0.2s",
            }}
              onMouseEnter={e => e.currentTarget.style.boxShadow = "0 4px 16px rgba(99,102,241,0.4)"}
              onMouseLeave={e => e.currentTarget.style.boxShadow = "0 2px 8px rgba(99,102,241,0.25)"}
            >
              <span style={{ fontSize: 14 }}>➕</span>
              {!sidebarCollapsed && <span>New Capture</span>}
            </button>
          </div>
        </div>

        {/* ===== MAIN ===== */}
        <div style={{ flex: 1, display: "flex", flexDirection: "column", overflow: "hidden", minWidth: 0 }}>
          {/* Top bar */}
          <div style={{
            background: T.surface, borderBottom: `1px solid ${T.border}`,
            padding: "0 20px", height: 52, display: "flex", alignItems: "center", justifyContent: "space-between", flexShrink: 0, gap: 12,
          }}>
            <div style={{ display: "flex", alignItems: "center", border: `1px solid ${T.border}`, borderRadius: 8, background: T.surfaceInput, flexShrink: 0 }}>
              {["Upload PCAP", "Trap CSV"].map((label, i) => (
                <button key={i} style={{
                  display: "flex", alignItems: "center", gap: 5, background: "none",
                  border: "none", borderRight: i === 0 ? `1px solid ${T.border}` : "none",
                  padding: "7px 12px", fontSize: 11, color: T.textSub, fontWeight: 500, cursor: "pointer", transition: "color 0.15s",
                }}
                  onMouseEnter={e => e.currentTarget.style.color = T.accent}
                  onMouseLeave={e => e.currentTarget.style.color = T.textSub}
                >
                  <Icon d={Icons.upload} size={12} />{label}
                </button>
              ))}
            </div>

            {/* File context */}
            <div style={{ display: "flex", alignItems: "center", gap: 6, flex: 1, minWidth: 0, overflow: "hidden" }}>
              <div style={{ display: "flex", alignItems: "center", gap: 6, background: T.surfaceAlt, borderRadius: 999, padding: "5px 12px", minWidth: 0 }}>
                {/* ENHANCEMENT: live-capture dot now pulses to signal an active session. */}
                <div className="ni-live-dot" style={{ width: 6, height: 6, borderRadius: "50%", background: "#22c55e", flexShrink: 0 }} />
                <span style={{ fontFamily: "'JetBrains Mono', monospace", color: T.textBody, fontWeight: 600, fontSize: 11, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>NA_166_port_1707_2157_d4.pcap</span>
              </div>
              <div style={{ display: "flex", alignItems: "center", gap: 5, background: T.surfaceAlt, borderRadius: 999, padding: "5px 12px", fontSize: 11, color: T.textMute, flexShrink: 0 }}>251 pkts</div>
              <div style={{ display: "flex", alignItems: "center", gap: 5, background: T.surfaceAlt, borderRadius: 999, padding: "5px 12px", fontSize: 11, color: T.textMute, flexShrink: 0 }}>
                Switch: <span style={{ fontFamily: "'JetBrains Mono', monospace", color: T.textBody }}>10.127.11.166</span>
              </div>
              <div style={{ display: "flex", alignItems: "center", gap: 5, background: T.dangerSoftBg, borderRadius: 999, padding: "5px 12px", fontSize: 11, color: T.dangerText, fontWeight: 600, flexShrink: 0, cursor: "pointer" }}
                onClick={() => setActiveTab("anomaly")} title="View anomaly findings">
                <SeverityGlyph level="critical" size={8} /> 7 anomalies
              </div>
            </div>

            <div style={{ display: "flex", gap: 10, alignItems: "center", flexShrink: 0 }}>
              <div style={{ display: "flex", alignItems: "center", border: `1px solid ${T.border}`, borderRadius: 8, background: T.surfaceInput }}>
                {["JSON", "CSV", "PCAP"].map((label, i) => (
                  <button key={i} style={{
                    display: "flex", alignItems: "center", gap: 5, background: "none",
                    border: "none", borderRight: i < 2 ? `1px solid ${T.border}` : "none",
                    padding: "7px 12px", fontSize: 11, color: T.textSub, fontWeight: 500, cursor: "pointer", transition: "color 0.15s",
                  }}
                    onMouseEnter={e => e.currentTarget.style.color = T.accent}
                    onMouseLeave={e => e.currentTarget.style.color = T.textSub}
                  >
                    <Icon d={Icons.download} size={12} />{label}
                  </button>
                ))}
              </div>
              {/* ENHANCEMENT: dark-mode toggle for dim NOC environments (shortcut: d). */}
              <button onClick={() => setDarkMode(m => !m)} title={darkMode ? "Switch to light mode (d)" : "Switch to dark mode (d)"}
                style={{
                  display: "flex", alignItems: "center", justifyContent: "center",
                  background: T.surfaceInput, border: `1px solid ${T.border}`, borderRadius: 8,
                  width: 32, height: 32, cursor: "pointer", color: T.textSub, transition: "all 0.2s",
                }}
                onMouseEnter={e => { e.currentTarget.style.color = T.accent; e.currentTarget.style.borderColor = T.accent; }}
                onMouseLeave={e => { e.currentTarget.style.color = T.textSub; e.currentTarget.style.borderColor = T.border; }}
              >
                <Icon d={darkMode ? Icons.sun : Icons.moon} size={14} />
              </button>
              <button onClick={() => setAiOpen(!aiOpen)}
                style={{
                  display: "flex", alignItems: "center", gap: 5,
                  background: aiOpen ? T.accentGrad : T.surfaceInput,
                  border: aiOpen ? `1px solid ${T.accent}` : `1px solid ${T.border}`, borderRadius: 8,
                  padding: "7px 14px", fontSize: 11, fontWeight: 600, cursor: "pointer",
                  color: aiOpen ? "#fff" : T.accent,
                  boxShadow: aiOpen ? "0 2px 8px rgba(99,102,241,0.25)" : "none",
                  transition: "all 0.2s",
                }}
              >
                <Icon d={Icons.ai} size={13} color={aiOpen ? "#fff" : T.accent} />AI Analyst
              </button>
            </div>
          </div>

          {/* Content + AI Drawer */}
          <div style={{ flex: 1, display: "flex", overflow: "hidden" }}>
            <div style={{ flex: 1, display: "flex", flexDirection: "column", overflow: "hidden", minWidth: 0 }}>
              {/* Tab header */}
              <div style={{ padding: "12px 24px 0", flexShrink: 0, display: "flex", alignItems: "flex-end", justifyContent: "space-between" }}>
                <div>
                  <div style={{ fontSize: 16, fontWeight: 700, color: T.text, letterSpacing: "-0.01em" }}>{currentNav?.label}</div>
                  <div style={{ fontSize: 11, color: T.textFaint, marginTop: 2 }}>{tabDescriptions[activeTab]}</div>
                </div>
                {/* ENHANCEMENT: passive shortcut hint for discoverability. */}
                <div style={{ fontSize: 9, color: T.textGhost, fontFamily: "'JetBrains Mono', monospace", paddingBottom: 2 }}>
                  / filter · 1–6 tabs · d theme
                </div>
              </div>

              {/* ENHANCEMENT: key on activeTab triggers a subtle fade-up on tab switch. */}
              <div key={activeTab} className="ni-tabpane" style={{ flex: 1, overflow: "auto", padding: "16px 24px 80px" }}>
                {renderContent()}
              </div>
            </div>

            {/* AI Drawer */}
            {aiOpen && (
              <div style={{
                width: drawerWidth, minWidth: DRAWER_MIN, background: T.surfaceAlt,
                borderLeft: `1px solid ${T.border}`, display: "flex", flexDirection: "column",
                flexShrink: 0, overflow: "hidden", position: "relative",
                transition: isResizing ? "none" : "width 0.2s ease",
              }}>
                {/* Drag handle */}
                <div
                  onMouseDown={() => setIsResizing(true)}
                  style={{
                    position: "absolute", left: -3, top: 0, bottom: 0, width: 6,
                    cursor: "col-resize", zIndex: 10,
                  }}
                >
                  <div style={{ width: 2, height: "100%", margin: "0 auto", background: isResizing ? T.accent : "transparent", transition: "background 0.15s" }} />
                </div>

                <div style={{ padding: "12px 16px", borderBottom: `1px solid ${T.border}`, display: "flex", justifyContent: "space-between", alignItems: "center", background: T.surface }}>
                  <div>
                    <div style={{ fontSize: 13, fontWeight: 700, color: T.textBody }}>AI Protocol Analyst</div>
                    <div style={{ fontSize: 10, color: T.textFaint, marginTop: 1, fontFamily: "'JetBrains Mono', monospace", display: "flex", alignItems: "center", gap: 5 }}>
                      <span style={{ width: 5, height: 5, borderRadius: "50%", background: T.ok, display: "inline-block" }} />
                      llama3.2 via Ollama
                    </div>
                  </div>
                  <div style={{ display: "flex", gap: 4 }}>
                    <button onClick={toggleWideDrawer} title={drawerWidth >= DRAWER_WIDE ? "Collapse" : "Widen"}
                      style={{ background: drawerWidth >= DRAWER_WIDE ? T.accentSoft : T.surfaceInset, border: "none", cursor: "pointer", color: drawerWidth >= DRAWER_WIDE ? T.accent : T.textMute, padding: 5, borderRadius: 6, transition: "all 0.15s" }}
                    ><Icon d="M8 3H5a2 2 0 00-2 2v3m0 8v3a2 2 0 002 2h3m8 0h3a2 2 0 002-2v-3m0-8V5a2 2 0 00-2-2h-3" size={14} /></button>
                    <button onClick={() => setAiOpen(false)} title="Close (Esc)" style={{ background: T.surfaceInset, border: "none", cursor: "pointer", color: T.textMute, padding: 5, borderRadius: 6, transition: "all 0.15s" }}
                      onMouseEnter={e => e.currentTarget.style.background = T.borderStrong}
                      onMouseLeave={e => e.currentTarget.style.background = T.surfaceInset}
                    ><Icon d={Icons.close} size={14} /></button>
                  </div>
                </div>

                {/* Model config row */}
                <div style={{ display: "flex", flexDirection: "column", gap: 8, padding: "10px 16px", borderBottom: `1px solid ${T.border}`, background: T.surface }}>
                  <div style={{ display: "flex", gap: 6 }}>
                    <select style={{ border: `1px solid ${T.border}`, borderRadius: 6, padding: "5px 8px", fontSize: 11, color: T.accent, fontWeight: 600, background: T.surface, flexShrink: 0, width: 90 }}>
                      <option>Ollama</option>
                    </select>
                    <input readOnly value="llama3.2" style={{ flex: 1, minWidth: 0, border: `1px solid ${T.border}`, borderRadius: 6, padding: "5px 8px", fontSize: 11, fontFamily: "'JetBrains Mono', monospace", color: T.textBody, background: T.surface }} />
                  </div>
                  <div style={{ display: "flex", gap: 6 }}>
                    <input placeholder="API key" style={{ flex: 1, minWidth: 0, border: `1px solid ${T.border}`, borderRadius: 6, padding: "5px 8px", fontSize: 11, color: T.textFaint, background: T.surface }} />
                    <button style={{ background: T.accent, border: "none", borderRadius: 6, padding: "5px 16px", fontSize: 11, fontWeight: 700, color: "#fff", cursor: "pointer", flexShrink: 0 }}>Apply</button>
                  </div>
                </div>

                {/* Sub-tabs: Chat / RFC-EXOS / MCP */}
                <div style={{ display: "flex", borderBottom: `1px solid ${T.border}`, background: T.surface }}>
                  {aiSubTabs.map(t => (
                    <button key={t.id} onClick={() => setAiSubTab(t.id)}
                      style={{
                        flex: 1, padding: "10px 0", fontSize: 11, fontWeight: aiSubTab === t.id ? 700 : 400,
                        color: aiSubTab === t.id ? T.accent : T.textFaint,
                        background: "none", border: "none", cursor: "pointer",
                        borderBottom: aiSubTab === t.id ? `2px solid ${T.accent}` : "2px solid transparent",
                        letterSpacing: "0.02em", display: "flex", alignItems: "center", justifyContent: "center", gap: 5,
                      }}
                    ><span>{t.icon}</span>{t.label}</button>
                  ))}
                </div>

                {/* File context bar */}
                <div style={{ display: "flex", alignItems: "center", gap: 8, padding: "8px 16px", borderBottom: `1px solid ${T.border}`, background: T.surface, fontSize: 10 }}>
                  <span style={{ fontFamily: "'JetBrains Mono', monospace", color: T.textMute }}>NA_166_port_1707_2157_d4.pcap</span>
                  <span style={{ color: T.textGhost }}>·</span>
                  <span style={{ fontFamily: "'JetBrains Mono', monospace", color: T.accent, fontWeight: 600 }}>10.127.11.166</span>
                  <span style={{ color: T.textGhost }}>·</span>
                  <span style={{ color: T.textFaint }}>{turnCount}/20 turns</span>
                </div>

                {/* Sub-tab content */}
                <div style={{ flex: 1, overflow: "auto", padding: 16, display: "flex", flexDirection: "column", gap: 16 }}>

                  {aiSubTab === "chat" && (
                    <>
                      <div style={{ background: T.dangerSoftBg, border: `1px solid ${T.dangerSoftBorder}`, borderRadius: 8, padding: 12, cursor: "pointer" }}
                        onClick={() => setActiveTab("anomaly")}>
                        <div style={{ fontFamily: "'JetBrains Mono', monospace", fontSize: 12, color: T.textBody, fontWeight: 700, display: "flex", alignItems: "center", gap: 6 }}>
                          <SeverityGlyph level="critical" size={10} />
                          {anomalies.length} ANOMALIES · {anomalies.some(a => a.severity === "critical") ? "CRITICAL" : "REVIEW"}
                        </div>
                        <div style={{ fontSize: 10, color: T.dangerText, marginTop: 3 }}>Click to investigate →</div>
                      </div>

                      <div>
                        <div style={{ fontSize: 10, fontWeight: 700, color: T.textFaint, marginBottom: 8, letterSpacing: "0.06em", textTransform: "uppercase" }}>Based on this capture</div>
                        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 6 }}>
                          {captureQuickChecks.map((t, i) => (
                            <button key={i} style={{ background: T.surface, borderRadius: 6, padding: "8px 10px", fontSize: 11, color: T.textSub, display: "flex", alignItems: "center", gap: 6, border: `1px solid ${T.borderSubtle}`, fontWeight: 500, cursor: "pointer" }}>
                              <span>{t.icon}</span>{t.label}
                            </button>
                          ))}
                        </div>
                      </div>

                      <div>
                        <div style={{ fontSize: 10, fontWeight: 700, color: T.textFaint, marginBottom: 8, letterSpacing: "0.06em", textTransform: "uppercase" }}>Pcap analysis</div>
                        <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 6 }}>
                          {pcapQuickActions.map((t, i) => (
                            <button key={i} style={{ background: T.surface, borderRadius: 6, padding: "8px 10px", fontSize: 11, color: T.textSub, border: `1px solid ${T.borderSubtle}`, fontWeight: 500, cursor: "pointer" }}>
                              {t.label}
                            </button>
                          ))}
                        </div>
                      </div>

                      {/* ENHANCEMENT: inviting empty state — clickable example
                          questions pre-fill the input instead of a bare hint. */}
                      <div>
                        <div style={{ fontSize: 10, fontWeight: 700, color: T.textFaint, marginBottom: 8, letterSpacing: "0.06em", textTransform: "uppercase" }}>Try asking</div>
                        <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                          {aiExampleQuestions.map((q, i) => (
                            <button key={i} onClick={() => setAiInput(q)}
                              style={{
                                textAlign: "left", background: T.surface, border: `1px solid ${T.borderSubtle}`,
                                borderRadius: 8, padding: "9px 12px", fontSize: 11, color: T.textSub,
                                cursor: "pointer", transition: "all 0.15s", lineHeight: 1.4,
                              }}
                              onMouseEnter={e => { e.currentTarget.style.borderColor = T.accentSoftBorder; e.currentTarget.style.color = T.accentText; e.currentTarget.style.background = T.accentSoft; }}
                              onMouseLeave={e => { e.currentTarget.style.borderColor = T.borderSubtle; e.currentTarget.style.color = T.textSub; e.currentTarget.style.background = T.surface; }}
                            >💡 {q}</button>
                          ))}
                        </div>
                        <div style={{ color: T.textGhost, fontSize: 10, marginTop: 10 }}>
                          Answers reference this capture — the model sees decoded packets, not raw bytes.
                        </div>
                      </div>
                    </>
                  )}

                  {aiSubTab === "rfc" && (
                    <>
                      <div>
                        <div style={{ fontSize: 10, fontWeight: 700, color: T.textFaint, marginBottom: 8, letterSpacing: "0.06em", textTransform: "uppercase" }}>Context</div>
                        <select
                          value={rfcMode}
                          onChange={e => { setRfcMode(e.target.value); setRfcProtocol(null); setRfcLookup(""); }}
                          style={{ width: "100%", border: `1px solid ${T.border}`, borderRadius: 8, padding: "8px 12px", fontSize: 12, fontWeight: 600, color: T.textBody, background: T.surface }}
                        >
                          <option value="rfc">📖 RFC Standard</option>
                          <option value="exos">⚙️ EXOS / Switch Engine</option>
                        </select>
                      </div>

                      <div>
                        <div style={{ fontSize: 10, fontWeight: 700, color: T.textFaint, marginBottom: 8, letterSpacing: "0.06em", textTransform: "uppercase" }}>
                          {rfcMode === "rfc" ? "RFC analysis — pick a protocol" : "Switch engine — pick a protocol"}
                        </div>
                        <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                          {rfcProtocolList.map(p => (
                            <button key={p} onClick={() => setRfcProtocol(p)}
                              style={{
                                padding: "5px 14px", borderRadius: 14, fontSize: 11, fontWeight: 600, cursor: "pointer",
                                background: rfcProtocol === p ? T.accentSoft : T.surface,
                                border: rfcProtocol === p ? `1px solid ${T.accent}` : `1px solid ${T.border}`,
                                color: rfcProtocol === p ? T.accentText : T.textSub,
                              }}
                            >{p}</button>
                          ))}
                        </div>
                      </div>

                      <div style={{ display: "flex", gap: 6 }}>
                        <input value={rfcLookup} onChange={e => setRfcLookup(e.target.value)}
                          placeholder={rfcMode === "rfc" ? "RFC # e.g. 793" : "Search commands, debug steps..."}
                          style={{ flex: 1, border: `1px solid ${T.border}`, borderRadius: 8, padding: "8px 12px", fontSize: 11, fontFamily: "'JetBrains Mono', monospace", background: T.surface, color: T.textBody }} />
                        <button style={{ background: T.accent, border: "none", borderRadius: 8, padding: "8px 16px", fontSize: 11, fontWeight: 700, color: "#fff", cursor: "pointer" }}>Look up</button>
                      </div>

                      <div style={{ background: T.surface, border: `1px solid ${T.borderSubtle}`, borderRadius: 8, padding: 14, fontSize: 12, color: T.textSub, lineHeight: 1.5 }}>
                        {rfcProtocol
                          ? (rfcMode === "rfc"
                              ? <>Showing the RFC standard and packet structure for <b>{rfcProtocol}</b> based on this capture.</>
                              : <>Showing Switch Engine CLI commands, debug steps, and EMS log references for <b>{rfcProtocol}</b>.</>)
                          : (rfcMode === "rfc"
                              ? "Select a protocol above or enter an RFC number to look up the standard, packet structure, and relevant details."
                              : "Select a protocol above to look up Switch Engine CLI commands, debug steps, and EMS log references.")}
                      </div>

                      {rfcMode === "exos" && (
                        <button style={{ display: "flex", alignItems: "center", justifyContent: "space-between", background: T.surface, border: `1px solid ${T.borderSubtle}`, borderRadius: 8, padding: "10px 14px", fontSize: 12, color: T.textBody, fontWeight: 500, cursor: "pointer" }}>
                          Full Switch Engine Runbook <span>›</span>
                        </button>
                      )}

                      <div style={{ flex: 1, minHeight: 20, fontSize: 10, color: T.textFaint }}>
                        {rfcMode === "rfc"
                          ? "Responses reference official RFC documentation."
                          : "Responses use RAG-enriched Switch Engine documentation — no live switch required."}
                      </div>
                    </>
                  )}

                  {aiSubTab === "mcp" && (
                    <>
                      <div style={{ fontSize: 10, fontWeight: 700, color: T.accent, marginBottom: 8, letterSpacing: "0.06em", textTransform: "uppercase" }}>Live switch — exos-mcp-server</div>
                      <div style={{ display: "flex", gap: 6 }}>
                        <input value={mcpSwitchIp} onChange={e => setMcpSwitchIp(e.target.value)}
                          style={{ flex: 1, border: `1px solid ${T.border}`, borderRadius: 8, padding: "8px 12px", fontSize: 11, fontFamily: "'JetBrains Mono', monospace", background: T.surface, color: T.textBody }} />
                        <button style={{ background: T.accentSoft, border: `1px solid ${T.accentSoftBorder}`, borderRadius: 8, padding: "8px 16px", fontSize: 11, fontWeight: 700, color: T.accentText, cursor: "pointer" }}>Set</button>
                      </div>
                      <div style={{ fontSize: 10, color: T.textFaint, lineHeight: 1.5 }}>
                        Queries in this tab are sent directly to the MCP server — not the AI. Include an IP or set it above.
                      </div>

                      <div>
                        <button onClick={() => setMcpActionsOpen(o => !o)} style={{ display: "flex", justifyContent: "space-between", width: "100%", background: "none", border: "none", cursor: "pointer", padding: 0, marginBottom: 8 }}>
                          <span style={{ fontSize: 10, fontWeight: 700, color: T.accent, letterSpacing: "0.06em", textTransform: "uppercase" }}>Quick actions</span>
                          <span style={{ fontSize: 10, color: T.accent, fontWeight: 700 }}>{mcpActionsOpen ? "▲ Hide" : "▼ Show"}</span>
                        </button>
                        {mcpActionsOpen && mcpQuickActionGroups.map(g => (
                          <div key={g.group} style={{ marginBottom: 10 }}>
                            <div style={{ fontSize: 9, fontWeight: 700, color: T.textFaint, marginBottom: 6, letterSpacing: "0.06em", textTransform: "uppercase" }}>{g.group}</div>
                            <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                              {g.actions.map(a => (
                                <button key={a} style={{ background: T.surface, border: `1px solid ${T.border}`, borderRadius: 8, padding: "8px 14px", fontSize: 11, fontWeight: 600, color: T.textBody, cursor: "pointer" }}>{a}</button>
                              ))}
                            </div>
                          </div>
                        ))}
                      </div>

                      <div style={{ background: T.surface, border: `1px solid ${T.borderSubtle}`, borderRadius: 8, padding: 14, fontSize: 12, color: T.textSub, lineHeight: 1.5 }}>
                        <b style={{ color: T.accent }}>MCP Mode</b> — queries here go directly to <b>exos-mcp-server</b>.<br /><br />
                        Set a switch IP above or include it in your query (e.g. <i>show vlans on {mcpSwitchIp}</i>).
                      </div>

                      <div style={{ background: T.surfaceAlt, border: `1px solid ${T.borderSubtle}`, borderRadius: 8, padding: 10, fontFamily: "'JetBrains Mono', monospace", fontSize: 10, color: T.accent, flex: 1 }}>
                        python3.10 main.py --transport sse --host 0.0.0.0 --port 8000
                      </div>
                    </>
                  )}
                </div>

                <div style={{ padding: 12, borderTop: `1px solid ${T.border}`, background: T.surface }}>
                  <div style={{ display: "flex", gap: 6 }}>
                    <input value={aiInput} onChange={e => setAiInput(e.target.value)}
                      placeholder={aiSubTab === "mcp" ? "Ask about your switch (e.g. show vlans on 10.127.0.1)..." : aiSubTab === "rfc" ? "Ask about RFC standards, protocol specs..." : "Ask about protocols, RFCs, analysis..."}
                      style={{ flex: 1, border: `1px solid ${T.border}`, borderRadius: 8, padding: "8px 12px", fontSize: 11, outline: "none", background: T.surfaceInput, color: T.textBody, transition: "border-color 0.15s" }}
                      onFocus={e => e.target.style.borderColor = T.accent}
                      onBlur={e => e.target.style.borderColor = T.border}
                    />
                    <button title="Send" style={{
                      background: T.accentGrad, border: "none", borderRadius: 8,
                      width: 36, height: 36, display: "flex", alignItems: "center", justifyContent: "center", cursor: "pointer",
                      boxShadow: "0 2px 6px rgba(99,102,241,0.3)", flexShrink: 0,
                    }}>
                      <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="#fff" strokeWidth="2"><path d="M22 2L11 13M22 2l-7 20-4-9-9-4 20-7z" /></svg>
                    </button>
                    <button onClick={clearAiContext} title="Clear context"
                      style={{
                        background: T.surfaceInset, border: `1px solid ${T.border}`, borderRadius: 8,
                        width: 36, height: 36, display: "flex", alignItems: "center", justifyContent: "center", cursor: "pointer",
                        color: T.textMute, transition: "all 0.15s", flexShrink: 0,
                      }}
                      onMouseEnter={e => { e.currentTarget.style.background = T.dangerSoftBg; e.currentTarget.style.color = T.dangerText; e.currentTarget.style.borderColor = T.dangerSoftBorder; }}
                      onMouseLeave={e => { e.currentTarget.style.background = T.surfaceInset; e.currentTarget.style.color = T.textMute; e.currentTarget.style.borderColor = T.border; }}
                    >
                      <Icon d={Icons.close} size={14} />
                    </button>
                  </div>
                </div>
              </div>
            )}
          </div>

          {/* Topology Bar */}
          {/* ENHANCEMENT: the floating bar can now be minimized to a small pill
              so it never blocks table rows or the flow diagram. */}
          {topoMinimized ? (
            <button onClick={() => setTopoMinimized(false)} title="Show topology bar"
              className="ni-fade"
              style={{
                position: "fixed", bottom: 16, left: "50%", transform: "translateX(-50%)",
                background: T.surface, border: `1px solid ${T.border}`, borderRadius: 999,
                padding: "6px 14px", display: "flex", alignItems: "center", gap: 6,
                boxShadow: T.shadowLg, zIndex: 100, cursor: "pointer",
                fontSize: 10, color: T.textMute, fontWeight: 700, textTransform: "uppercase", letterSpacing: "0.08em",
              }}>
              <div style={{ width: 6, height: 6, borderRadius: "50%", background: topoTab === "merged" ? "#22c55e" : topoTab === "sw1" ? "#6366f1" : topoTab === "sw2" ? "#f59e0b" : "#ec4899" }} />
              Topology
              <Icon d={Icons.chevronUp} size={11} />
            </button>
          ) : (
            <div className="ni-fade" style={{
              position: "fixed", bottom: 16, left: "50%", transform: "translateX(-50%)",
              background: T.surface, border: `1px solid ${T.border}`, borderRadius: 12, padding: "5px 6px",
              display: "flex", gap: 3, alignItems: "center",
              boxShadow: T.shadowLg,
              zIndex: 100,
            }}>
              <span style={{ fontSize: 9, color: T.textFaint, fontWeight: 700, padding: "0 10px", textTransform: "uppercase", letterSpacing: "0.08em" }}>Topology</span>
              {[
                { id: "merged", label: "Merged", dot: "#22c55e" },
                { id: "sw1", label: "10.127.11.166", dot: "#6366f1" },
                { id: "sw2", label: "Sw2", dot: "#f59e0b" },
                { id: "sw3", label: "Sw3", dot: "#ec4899" },
              ].map(t => (
                <button key={t.id} onClick={() => setTopoTab(t.id)}
                  style={{
                    display: "flex", alignItems: "center", gap: 5,
                    padding: "5px 12px", borderRadius: 7, border: "none", cursor: "pointer",
                    background: topoTab === t.id ? T.navActiveBg : "transparent",
                    color: topoTab === t.id ? T.accentText : T.textMute,
                    fontSize: 11, fontWeight: topoTab === t.id ? 600 : 400,
                    transition: "all 0.15s",
                  }}
                  onMouseEnter={e => { if (topoTab !== t.id) { e.currentTarget.style.color = T.textBody; e.currentTarget.style.background = T.rowHover; } }}
                  onMouseLeave={e => { if (topoTab !== t.id) { e.currentTarget.style.color = T.textMute; e.currentTarget.style.background = "transparent"; } }}
                >
                  <div style={{ width: 6, height: 6, borderRadius: "50%", background: t.dot, boxShadow: topoTab === t.id ? `0 0 6px ${t.dot}50` : "none" }} />
                  {t.label}
                </button>
              ))}
              <button onClick={() => setTopoMinimized(true)} title="Minimize topology bar"
                style={{ background: "transparent", border: "none", cursor: "pointer", color: T.textFaint, padding: "4px 6px", borderRadius: 6, display: "flex", alignItems: "center", transition: "color 0.15s" }}
                onMouseEnter={e => e.currentTarget.style.color = T.textBody}
                onMouseLeave={e => e.currentTarget.style.color = T.textFaint}
              >
                <Icon d={Icons.chevronDown} size={12} />
              </button>
            </div>
          )}
        </div>
      </div>
    </ThemeContext.Provider>
  );
}

// ============================================================================
// ENHANCEMENT: bandwidth row with animated fill + hover readout, shared with
// the "Bandwidth by Protocol" panel. Defined at module scope so it can use the
// theme context like every other primitive.
// ============================================================================
const BandwidthRow = ({ d }) => {
  const T = useTheme();
  const mounted = useMounted();
  const [hovered, setHovered] = useState(false);
  return (
    <div
      onMouseEnter={() => setHovered(true)}
      onMouseLeave={() => setHovered(false)}
      style={{
        display: "flex", alignItems: "center", gap: 10, marginBottom: 5,
        padding: "2px 6px", borderRadius: 4,
        background: hovered ? T.rowHover : "transparent",
        transition: "background 0.15s",
      }}
    >
      <span style={{ fontSize: 11, color: d.color, fontWeight: 600, width: 40 }}>{d.name}</span>
      <div style={{ flex: 1, background: T.surfaceInset, borderRadius: 4, height: 10, overflow: "hidden" }}>
        <div style={{ width: mounted ? `${d.pct}%` : "0%", background: d.color, height: "100%", borderRadius: 4, transition: "width 0.6s cubic-bezier(0.22,1,0.36,1)" }} />
      </div>
      <span style={{ fontSize: 10, color: hovered ? T.textBody : T.textFaint, fontFamily: "'JetBrains Mono', monospace", width: hovered ? 92 : 50, textAlign: "right", whiteSpace: "nowrap", transition: "color 0.15s" }}>
        {d.bytes}{hovered ? <span style={{ color: T.textFaint }}> · {d.pct}%</span> : ""}
      </span>
    </div>
  );
};
