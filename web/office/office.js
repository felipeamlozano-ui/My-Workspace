/**
 * web/office/office.js — Agentic OS Vibecraft Virtual Office (Top-Down Pixel Art)
 *
 * Gather.town / 16-Bit RPG Aesthetic:
 * - Left Room: Workstation/Office (Wood floor, CRT computers, bookshelves, clock, plants, wastebasket)
 * - Corridor: Black-and-white checkered tile entrance threshold
 * - Right Room: Lounge/Coffee Area (Blue carpet, magenta sofas, coffee table with mug, paintings, water cooler)
 * - 5 AI Agents: Coordinator, Developer (Runner), WhatsApp (Broker), Auditor, Device Manager
 * - 4 Visual States: repouso (🟢), alerta (🟡), execução (🔵), espera (🟣)
 * - 16-Bit Retro RPG Dialogue Box with one-click Ed25519 approval flow
 * - Loopback synchronization with /api/office/state, /api/office/trigger, /api/office/approve
 */

(function () {
  "use strict";

  // =========================================================================
  // 1. AUDIO SYNTHESIS SYSTEM (8-BIT RETRO SOUND FX VIA WEB AUDIO API)
  // =========================================================================
  class RetroAudio {
    constructor() {
      this.enabled = true;
      this.ctx = null;
    }

    _init() {
      if (!this.ctx && (window.AudioContext || window.webkitAudioContext)) {
        const AudioCtx = window.AudioContext || window.webkitAudioContext;
        this.ctx = new AudioCtx();
      }
      if (this.ctx && this.ctx.state === "suspended") {
        this.ctx.resume();
      }
    }

    toggle() {
      this.enabled = !this.enabled;
      return this.enabled;
    }

    playBlip() {
      if (!this.enabled) return;
      try {
        this._init();
        if (!this.ctx) return;
        const osc = this.ctx.createOscillator();
        const gain = this.ctx.createGain();
        osc.type = "square";
        osc.frequency.setValueAtTime(440, this.ctx.currentTime);
        osc.frequency.exponentialRampToValueAtTime(880, this.ctx.currentTime + 0.04);
        gain.gain.setValueAtTime(0.04, this.ctx.currentTime);
        gain.gain.exponentialRampToValueAtTime(0.001, this.ctx.currentTime + 0.04);
        osc.connect(gain);
        gain.connect(this.ctx.destination);
        osc.start();
        osc.stop(this.ctx.currentTime + 0.05);
      } catch (e) {}
    }

    playSelect() {
      if (!this.enabled) return;
      try {
        this._init();
        if (!this.ctx) return;
        const osc = this.ctx.createOscillator();
        const gain = this.ctx.createGain();
        osc.type = "square";
        osc.frequency.setValueAtTime(523.25, this.ctx.currentTime); // C5
        osc.frequency.setValueAtTime(659.25, this.ctx.currentTime + 0.06); // E5
        gain.gain.setValueAtTime(0.06, this.ctx.currentTime);
        gain.gain.exponentialRampToValueAtTime(0.001, this.ctx.currentTime + 0.12);
        osc.connect(gain);
        gain.connect(this.ctx.destination);
        osc.start();
        osc.stop(this.ctx.currentTime + 0.13);
      } catch (e) {}
    }

    playAlert() {
      if (!this.enabled) return;
      try {
        this._init();
        if (!this.ctx) return;
        const osc = this.ctx.createOscillator();
        const gain = this.ctx.createGain();
        osc.type = "sawtooth";
        osc.frequency.setValueAtTime(320, this.ctx.currentTime);
        osc.frequency.linearRampToValueAtTime(480, this.ctx.currentTime + 0.08);
        osc.frequency.linearRampToValueAtTime(320, this.ctx.currentTime + 0.16);
        gain.gain.setValueAtTime(0.08, this.ctx.currentTime);
        gain.gain.exponentialRampToValueAtTime(0.001, this.ctx.currentTime + 0.22);
        osc.connect(gain);
        gain.connect(this.ctx.destination);
        osc.start();
        osc.stop(this.ctx.currentTime + 0.23);
      } catch (e) {}
    }

    playFanfare() {
      if (!this.enabled) return;
      try {
        this._init();
        if (!this.ctx) return;
        const notes = [523.25, 659.25, 783.99, 1046.5]; // C5, E5, G5, C6
        notes.forEach((freq, idx) => {
          const osc = this.ctx.createOscillator();
          const gain = this.ctx.createGain();
          osc.type = "triangle";
          osc.frequency.setValueAtTime(freq, this.ctx.currentTime + idx * 0.09);
          gain.gain.setValueAtTime(0.08, this.ctx.currentTime + idx * 0.09);
          gain.gain.exponentialRampToValueAtTime(0.001, this.ctx.currentTime + idx * 0.09 + 0.14);
          osc.connect(gain);
          gain.connect(this.ctx.destination);
          osc.start(this.ctx.currentTime + idx * 0.09);
          osc.stop(this.ctx.currentTime + idx * 0.09 + 0.15);
        });
      } catch (e) {}
    }
  }

  const audio = new RetroAudio();

  // =========================================================================
  // 2. AGENTS & STATIONS DATA MODEL
  // =========================================================================
  const AGENTS = {
    coordinator: {
      id: "coordinator",
      name: "Coordinator Agent",
      role: "Orquestração Cognitiva & Roteamento Global",
      station: "coordinator",
      visualState: "repouso",
      desk: { x: 230, y: 140, w: 120, h: 65 },
      pos: { x: 290, y: 155 },
      loungePos: { x: 740, y: 200 },
      color: "#1e3a8a",
      hairColor: "#451a03",
      skinColor: "#fcd34d",
      shirtColor: "#1e40af",
      dialogues: [
        "Monitorando todas as estações e filas de tarefas do Agentic OS.",
        "A governança do sistema opera em conformidade estrita com GOV-006.",
        "Pronto para despachar novos planos de execução isolados.",
      ],
      loreIdx: 0,
    },
    runner: {
      id: "runner",
      name: "AgyRunner (Developer)",
      role: "Execução de Worktrees & Sandbox Ephemeral",
      station: "agrosense",
      visualState: "repouso",
      desk: { x: 80, y: 250, w: 115, h: 60 },
      pos: { x: 137, y: 265 },
      loungePos: { x: 790, y: 200 },
      color: "#059669",
      hairColor: "#18181b",
      skinColor: "#fed7aa",
      shirtColor: "#059669",
      dialogues: [
        "Compilando e isolando worktrees do projeto AgroSense.",
        "PathGuard ativo: nenhuma escrita fora dos subdiretórios permitidos.",
        "Todos os sandboxes efêmeros são limpos automaticamente ao concluir.",
      ],
      loreIdx: 0,
    },
    broker: {
      id: "broker",
      name: "WhatsApp & Comms Broker",
      role: "Gateway WAHA & Notificações Human-in-the-Loop",
      station: "tupilingo",
      visualState: "repouso",
      desk: { x: 380, y: 250, w: 115, h: 60 },
      pos: { x: 437, y: 265 },
      loungePos: { x: 840, y: 200 },
      color: "#0284c7",
      hairColor: "#78350f",
      skinColor: "#fde047",
      shirtColor: "#0284c7",
      dialogues: [
        "Conectado ao canal WhatsApp via WAHA NOWEB na porta 3000.",
        "Despachando desafios criptográficos para aprovação no WhatsApp.",
        "Canal bidirecional pronto para receber decisões de aprovação.",
      ],
      loreIdx: 0,
    },
    auditor: {
      id: "auditor",
      name: "System Auditor & Verifier",
      role: "PathGuard, Hashes RFC 8785 & Telemetria",
      station: "taskosaur",
      visualState: "repouso",
      desk: { x: 80, y: 400, w: 115, h: 60 },
      pos: { x: 137, y: 415 },
      loungePos: { x: 740, y: 375 },
      color: "#7c3aed",
      hairColor: "#9ca3af",
      skinColor: "#fbcfe8",
      shirtColor: "#475569",
      dialogues: [
        "Auditando a integridade dos hashes canônicos RFC 8785.",
        "Verificando assinaturas Ed25519 no broker de autorização.",
        "Vault 03-Findings sincronizado e livre de violações de segurança.",
      ],
      loreIdx: 0,
    },
    devices: {
      id: "devices",
      name: "Device & IoT Manager",
      role: "Ingestão de Telemetria & Calibração de Sensores",
      station: "coffeinsight",
      visualState: "repouso",
      desk: { x: 380, y: 400, w: 115, h: 60 },
      pos: { x: 437, y: 415 },
      loungePos: { x: 800, y: 375 },
      color: "#ea580c",
      hairColor: "#b91c1c",
      skinColor: "#fed7aa",
      shirtColor: "#ea580c",
      dialogues: [
        "Monitorando leituras de telemetria dos sensores MQTT do AgroSense.",
        "Threshold de umidade do solo configurado para alertas críticos.",
        "Simulador de telemetria conectado e respondendo via loopback.",
      ],
      loreIdx: 0,
    },
  };

  // State Store
  let systemState = {
    status: "online",
    timestamp: "",
    stations: {},
    hud: {
      supabase: "conectado",
      waha: "online",
      findings_count: 0,
      execution_bridge: "ativo",
    },
    tasks: [],
    pending_approvals: [],
  };

  let activeAgentModal = null;
  let hoveredEntity = null;
  let lastFrameTime = performance.now();
  let animTime = 0;

  // DOM Elements
  const canvas = document.getElementById("office-canvas");
  const ctx = canvas ? canvas.getContext("2d") : null;
  const tooltip = document.getElementById("canvas-tooltip");
  const statusClock = document.getElementById("status-clock");
  const consoleStream = document.getElementById("console-stream");

  // HUD Elements
  const valSupabase = document.getElementById("val-supabase");
  const valWaha = document.getElementById("val-waha");
  const valFindings = document.getElementById("val-findings");
  const valWorkers = document.getElementById("val-workers");
  const btnTriggerAnomaly = document.getElementById("btn-trigger-anomaly");
  const btnToggleSound = document.getElementById("btn-toggle-sound");
  const btnClearLogs = document.getElementById("btn-clear-logs");

  // RPG Modal Elements
  const modal = document.getElementById("dialogue-modal");
  const modalCloseBtn = document.getElementById("modal-close-btn");
  const modalAgentTitle = document.getElementById("modal-agent-title");
  const modalAgentName = document.getElementById("modal-agent-name");
  const modalAgentRole = document.getElementById("modal-agent-role");
  const modalStatusPill = document.getElementById("modal-status-pill");
  const modalSpeechText = document.getElementById("modal-speech-text");
  const modalTaskId = document.getElementById("modal-task-id");
  const modalPlanHashRow = document.getElementById("modal-plan-hash-row");
  const modalPlanHash = document.getElementById("modal-plan-hash");
  const modalChallengeRow = document.getElementById("modal-challenge-row");
  const modalChallengeToken = document.getElementById("modal-challenge-token");
  const modalApprovalBox = document.getElementById("modal-approval-box");
  const modalBtnApprove = document.getElementById("modal-btn-approve");
  const modalBtnTalk = document.getElementById("modal-btn-talk");
  const modalBtnTrigger = document.getElementById("modal-btn-trigger");
  const modalBtnLogs = document.getElementById("modal-btn-logs");
  const modalBtnDismiss = document.getElementById("modal-btn-dismiss");
  const portraitCanvas = document.getElementById("portrait-canvas");
  const pCtx = portraitCanvas ? portraitCanvas.getContext("2d") : null;

  // =========================================================================
  // 3. RETRO CONSOLE LOGGING
  // =========================================================================
  function logConsole(message, type = "info") {
    if (!consoleStream) return;
    const now = new Date();
    const timeStr = now.toTimeString().split(" ")[0];
    const line = document.createElement("div");
    line.className = `log-line ${type}`;
    line.textContent = `[${timeStr}] ${message}`;
    consoleStream.appendChild(line);
    consoleStream.scrollTop = consoleStream.scrollHeight;
  }

  // =========================================================================
  // 4. PROCEDURAL PIXEL-ART CANVAS RENDERER
  // =========================================================================
  // Disable image smoothing for crisp pixel graphics
  if (ctx) {
    ctx.imageSmoothingEnabled = false;
  }
  if (pCtx) {
    pCtx.imageSmoothingEnabled = false;
  }

  // Draw Wood Floor (Left Room: Workstation Area, 0 to 580)
  function drawWoodFloor(c, x, y, w, h) {
    c.fillStyle = "#a26d3e";
    c.fillRect(x, y, w, h);

    const plankH = 16;
    const plankW = 64;

    for (let py = y; py < y + h; py += plankH) {
      // Horizontal seam
      c.fillStyle = "#6d4420";
      c.fillRect(x, py, w, 1);

      // Staggered vertical plank dividers
      const rowIdx = Math.floor((py - y) / plankH);
      const offset = (rowIdx % 3) * 22;
      for (let px = x + offset; px < x + w; px += plankW) {
        c.fillStyle = "#6d4420";
        c.fillRect(px, py, 1, plankH);

        // Subtle plank nail dots
        c.fillStyle = "#4a2d13";
        c.fillRect(px + 4, py + 4, 1, 1);
        c.fillRect(px + plankW - 5, py + 4, 1, 1);
      }
    }
  }

  // Draw Checkered Floor (Doorway Threshold, 580 to 640)
  function drawCheckeredFloor(c, x, y, w, h) {
    const size = 16;
    for (let py = y; py < y + h; py += size) {
      for (let px = x; px < x + w; px += size) {
        const isWhite = ((px - x) / size + (py - y) / size) % 2 === 0;
        c.fillStyle = isWhite ? "#f1f5f9" : "#1e293b";
        c.fillRect(px, py, size, size);

        // Tile bevel line
        c.fillStyle = isWhite ? "#e2e8f0" : "#0f172a";
        c.fillRect(px + size - 1, py, 1, size);
        c.fillRect(px, py + size - 1, size, 1);
      }
    }
  }

  // Draw Lounge Area Floor & Carpet (Right Room: 640 to 960)
  function drawLoungeFloor(c, x, y, w, h) {
    // Outer border: dark mahogany wood
    c.fillStyle = "#5c3317";
    c.fillRect(x, y, w, h);

    // Carpet Coordinates
    const cx = x + 30;
    const cy = y + 30;
    const cw = w - 60;
    const ch = h - 60;

    // Carpet outer shadow
    c.fillStyle = "#0c1527";
    c.fillRect(cx - 2, cy - 2, cw + 4, ch + 4);

    // Carpet gold/cyan fringe border
    c.fillStyle = "#f59e0b";
    c.fillRect(cx, cy, cw, ch);
    c.fillStyle = "#0891b2";
    c.fillRect(cx + 3, cy + 3, cw - 6, ch - 6);

    // Royal Blue Plush Carpet Interior
    c.fillStyle = "#1e3a8a";
    c.fillRect(cx + 6, cy + 6, cw - 12, ch - 12);

    // Carpet woven pattern dots
    c.fillStyle = "#2563eb";
    for (let py = cy + 12; py < cy + ch - 12; py += 16) {
      for (let px = cx + 12; px < cx + cw - 12; px += 16) {
        c.fillRect(px, py, 2, 2);
      }
    }
  }

  // Draw Top Wall & Room Dividers
  function drawWalls(c) {
    // Top wall across entire canvas
    c.fillStyle = "#1e293b";
    c.fillRect(0, 0, 960, 90);

    // Wall top molding
    c.fillStyle = "#334155";
    c.fillRect(0, 0, 960, 6);

    // Wall bottom baseboard
    c.fillStyle = "#0f172a";
    c.fillRect(0, 84, 960, 6);
    c.fillStyle = "#475569";
    c.fillRect(0, 82, 960, 2);

    // Dividing Wall between Left and Right rooms
    // Top section: Y: 0 to 180, X: 580 to 600
    c.fillStyle = "#1e293b";
    c.fillRect(580, 0, 20, 180);
    c.fillStyle = "#0f172a";
    c.fillRect(580, 174, 20, 6);
    c.fillRect(598, 0, 2, 180);

    // Bottom section: Y: 380 to 540, X: 580 to 600
    c.fillStyle = "#1e293b";
    c.fillRect(580, 380, 20, 160);
    c.fillStyle = "#334155";
    c.fillRect(580, 380, 20, 6);
    c.fillRect(598, 380, 2, 160);
  }

  // Draw Bookshelf
  function drawBookshelf(c, x, y, w, h) {
    // Wood frame
    c.fillStyle = "#4a2505";
    c.fillRect(x, y, w, h);
    c.fillStyle = "#78350f";
    c.fillRect(x + 2, y + 2, w - 4, h - 4);

    // 3 Shelves
    const shelfH = (h - 8) / 3;
    const bookColors = ["#b91c1c", "#2563eb", "#15803d", "#d97706", "#7c3aed", "#0891b2", "#be123c"];

    for (let s = 0; s < 3; s++) {
      const sy = y + 4 + s * shelfH;
      // Shelf divider plank
      c.fillStyle = "#451a03";
      c.fillRect(x + 2, sy + shelfH - 3, w - 4, 3);

      // Books on shelf
      let bx = x + 5;
      let colorIdx = s * 2;
      while (bx < x + w - 8) {
        const bw = 4 + (bx % 3);
        const bh = shelfH - 6 - (bx % 4);
        c.fillStyle = bookColors[colorIdx % bookColors.length];
        c.fillRect(bx, sy + shelfH - 3 - bh, bw, bh);
        // Spine shadow
        c.fillStyle = "#00000033";
        c.fillRect(bx + bw - 1, sy + shelfH - 3 - bh, 1, bh);
        bx += bw + 1;
        colorIdx++;
      }
    }
  }

  // Draw Wall Clock
  function drawWallClock(c, x, y, t) {
    // Outer wooden rim
    c.fillStyle = "#78350f";
    c.beginPath();
    c.arc(x, y, 14, 0, Math.PI * 2);
    c.fill();

    // White clock face
    c.fillStyle = "#f8fafc";
    c.beginPath();
    c.arc(x, y, 11, 0, Math.PI * 2);
    c.fill();

    // Hour marks
    c.fillStyle = "#1e293b";
    c.fillRect(x - 1, y - 9, 2, 2);
    c.fillRect(x - 1, y + 7, 2, 2);
    c.fillRect(x - 9, y - 1, 2, 2);
    c.fillRect(x + 7, y - 1, 2, 2);

    // Ticking hands
    const secAngle = (t * 0.001) % 60 * ((Math.PI * 2) / 60);
    c.strokeStyle = "#0f172a";
    c.lineWidth = 1.5;
    c.beginPath();
    c.moveTo(x, y);
    c.lineTo(x + Math.sin(secAngle) * 7, y - Math.cos(secAngle) * 7);
    c.stroke();

    // Second hand in red
    c.strokeStyle = "#dc2626";
    c.lineWidth = 1;
    c.beginPath();
    c.moveTo(x, y);
    c.lineTo(x + Math.sin(secAngle * 10) * 8, y - Math.cos(secAngle * 10) * 8);
    c.stroke();
  }

  // Draw Framed Wall Art
  function drawWallArt(c, x, y, w, h, type) {
    // Gold frame
    c.fillStyle = "#b45309";
    c.fillRect(x, y, w, h);
    c.fillStyle = "#f59e0b";
    c.fillRect(x + 2, y + 2, w - 4, h - 4);
    c.fillStyle = "#0f172a";
    c.fillRect(x + 4, y + 4, w - 8, h - 8);

    if (type === "landscape") {
      // 16-bit mountain sunset landscape
      c.fillStyle = "#f97316";
      c.fillRect(x + 4, y + 4, w - 8, (h - 8) * 0.5);
      c.fillStyle = "#fef08a";
      c.fillRect(x + w * 0.45, y + 10, 8, 8);
      // Mountain triangles
      c.fillStyle = "#334155";
      c.beginPath();
      c.moveTo(x + 6, y + h - 5);
      c.lineTo(x + w * 0.35, y + 14);
      c.lineTo(x + w * 0.65, y + h - 5);
      c.fill();
      c.fillStyle = "#1e293b";
      c.beginPath();
      c.moveTo(x + w * 0.4, y + h - 5);
      c.lineTo(x + w * 0.7, y + 18);
      c.lineTo(x + w - 6, y + h - 5);
      c.fill();
    } else if (type === "coffee") {
      // Coffee mug pixel art
      c.fillStyle = "#78350f";
      c.fillRect(x + 4, y + 4, w - 8, h - 8);
      c.fillStyle = "#f8fafc";
      c.fillRect(x + w * 0.35, y + h * 0.4, 16, 12);
      c.fillRect(x + w * 0.35 + 16, y + h * 0.44, 4, 6);
      c.fillStyle = "#451a03";
      c.fillRect(x + w * 0.35 + 2, y + h * 0.4 + 2, 12, 3);
      // Steam
      c.fillStyle = "#e2e8f0";
      c.fillRect(x + w * 0.4, y + h * 0.25, 2, 4);
      c.fillRect(x + w * 0.5, y + h * 0.22, 2, 5);
    } else {
      // Retro Certificate / Plaque
      c.fillStyle = "#0284c7";
      c.fillRect(x + 4, y + 4, w - 8, h - 8);
      c.fillStyle = "#38bdf8";
      c.fillRect(x + 8, y + 8, w - 16, 3);
      c.fillStyle = "#e0f2fe";
      c.fillRect(x + 10, y + 14, w - 20, 2);
      c.fillRect(x + 10, y + 18, w - 24, 2);
      c.fillRect(x + 10, y + 22, w - 20, 2);
    }
  }

  // Draw Potted Plant
  function drawPlant(c, x, y, type = "ficus") {
    // Terracotta Pot
    c.fillStyle = "#9a3412";
    c.fillRect(x - 7, y - 2, 14, 4);
    c.fillRect(x - 6, y + 2, 12, 10);
    c.fillStyle = "#c2410c";
    c.fillRect(x - 5, y + 2, 3, 9);
    c.fillStyle = "#451a03";
    c.fillRect(x - 5, y - 1, 10, 2);

    // Leaves
    c.fillStyle = "#15803d";
    c.beginPath();
    c.arc(x - 5, y - 8, 7, 0, Math.PI * 2);
    c.arc(x + 5, y - 9, 8, 0, Math.PI * 2);
    c.arc(x, y - 15, 9, 0, Math.PI * 2);
    c.fill();

    // Leaf highlights
    c.fillStyle = "#22c55e";
    c.beginPath();
    c.arc(x - 2, y - 16, 4, 0, Math.PI * 2);
    c.arc(x + 4, y - 10, 3, 0, Math.PI * 2);
    c.fill();
  }

  // Draw Wastebasket
  function drawWastebasket(c, x, y) {
    c.fillStyle = "#334155";
    c.fillRect(x - 6, y - 10, 12, 14);
    c.fillStyle = "#64748b";
    c.fillRect(x - 7, y - 11, 14, 2);
    // Crumpled pixel papers
    c.fillStyle = "#f8fafc";
    c.fillRect(x - 3, y - 8, 4, 3);
    c.fillRect(x, y - 6, 3, 3);
  }

  // Draw Water Cooler / Coffee Station
  function drawWaterCooler(c, x, y, t) {
    // Stand
    c.fillStyle = "#e2e8f0";
    c.fillRect(x - 10, y - 10, 20, 30);
    c.fillStyle = "#94a3b8";
    c.fillRect(x - 10, y + 18, 20, 2);

    // Blue water bottle on top
    c.fillStyle = "#38bdf8";
    c.fillRect(x - 8, y - 28, 16, 18);
    c.fillStyle = "#0284c7";
    c.fillRect(x - 5, y - 31, 10, 3);

    // Animated water bubble
    const bubY = y - 14 - ((t * 0.02) % 12);
    c.fillStyle = "#ffffff";
    c.fillRect(x - 2, bubY, 2, 2);

    // Dispenser tap
    c.fillStyle = "#ef4444";
    c.fillRect(x - 6, y - 3, 3, 4);
    c.fillStyle = "#3b82f6";
    c.fillRect(x + 3, y - 3, 3, 4);
  }

  // Draw Plush Magenta Lounge Sofa
  function drawSofa(c, x, y, w, h, facing = "down") {
    // Sofa drop shadow
    c.fillStyle = "rgba(0, 0, 0, 0.4)";
    c.fillRect(x - 2, y + h - 2, w + 4, 6);

    // Main Sofa Body (Velvet Magenta / Pink)
    c.fillStyle = "#be185d";
    c.fillRect(x, y, w, h);

    if (facing === "down") {
      // Top backrest
      c.fillStyle = "#9d174d";
      c.fillRect(x, y, w, 14);
      c.fillStyle = "#db2777";
      c.fillRect(x + 2, y + 2, w - 4, 3);

      // Left & Right Armrests
      c.fillStyle = "#831843";
      c.fillRect(x, y + 4, 12, h - 4);
      c.fillRect(x + w - 12, y + 4, 12, h - 4);
      c.fillStyle = "#f472b6";
      c.fillRect(x + 2, y + 5, 8, 3);
      c.fillRect(x + w - 10, y + 5, 8, 3);

      // Cushions divider
      c.fillStyle = "#831843";
      c.fillRect(x + w * 0.5 - 1, y + 14, 2, h - 14);
    } else {
      // Bottom backrest (facing up)
      c.fillStyle = "#9d174d";
      c.fillRect(x, y + h - 14, w, 14);
      c.fillStyle = "#db2777";
      c.fillRect(x + 2, y + h - 13, w - 4, 3);

      // Armrests
      c.fillStyle = "#831843";
      c.fillRect(x, y, 12, h - 4);
      c.fillRect(x + w - 12, y, 12, h - 4);
      c.fillStyle = "#f472b6";
      c.fillRect(x + 2, y + 1, 8, 3);
      c.fillRect(x + w - 10, y + 1, 8, 3);

      // Cushions divider
      c.fillStyle = "#831843";
      c.fillRect(x + w * 0.5 - 1, y, 2, h - 14);
    }
  }

  // Draw Wooden Coffee Table with Steaming Mug
  function drawCoffeeTable(c, x, y, w, h, t) {
    // Table shadow
    c.fillStyle = "rgba(0, 0, 0, 0.4)";
    c.fillRect(x - 2, y + h - 2, w + 4, 5);

    // Tabletop: Oak wood
    c.fillStyle = "#78350f";
    c.fillRect(x, y, w, h);
    c.fillStyle = "#92400e";
    c.fillRect(x + 2, y + 2, w - 4, h - 4);
    c.fillStyle = "#b45309";
    c.fillRect(x + 4, y + 4, w - 8, 3);

    // Magazine / Documents
    c.fillStyle = "#f8fafc";
    c.fillRect(x + 12, y + 10, 18, 14);
    c.fillStyle = "#38bdf8";
    c.fillRect(x + 14, y + 12, 14, 2);
    c.fillStyle = "#94a3b8";
    c.fillRect(x + 14, y + 16, 14, 2);

    // Ceramic Coffee Mug
    const mx = x + w - 24;
    const my = y + 12;
    c.fillStyle = "#f8fafc";
    c.fillRect(mx, my, 8, 9);
    c.fillRect(mx + 8, my + 2, 3, 5); // handle
    c.fillStyle = "#451a03"; // dark coffee
    c.fillRect(mx + 1, my + 1, 6, 2);

    // Rising Animated Steam Particles
    const steam1 = (t * 0.003) % 1;
    const steam2 = ((t * 0.003) + 0.5) % 1;

    c.fillStyle = "rgba(255, 255, 255, " + (1 - steam1) * 0.8 + ")";
    c.fillRect(mx + 2 + Math.sin(steam1 * 6) * 3, my - 3 - steam1 * 14, 2, 2);

    c.fillStyle = "rgba(255, 255, 255, " + (1 - steam2) * 0.8 + ")";
    c.fillRect(mx + 4 + Math.cos(steam2 * 6) * 3, my - 3 - steam2 * 14, 2, 2);
  }

  // Draw Workstation Desk with Retro CRT Computer
  function drawDesk(c, desk, agent, t) {
    const { x, y, w, h } = desk;

    // Drop shadow
    c.fillStyle = "rgba(0, 0, 0, 0.4)";
    c.fillRect(x - 2, y + h - 2, w + 4, 6);

    // Wooden desk surface
    c.fillStyle = "#5c3317";
    c.fillRect(x, y, w, h);
    c.fillStyle = "#78350f";
    c.fillRect(x + 2, y + 2, w - 4, h - 4);
    c.fillStyle = "#92400e";
    c.fillRect(x + 3, y + 3, w - 6, 4);

    // Keyboard & Mouse
    c.fillStyle = "#334155";
    c.fillRect(x + 24, y + h - 14, 26, 8);
    c.fillStyle = "#64748b";
    c.fillRect(x + 26, y + h - 13, 22, 6);
    c.fillStyle = "#475569";
    c.fillRect(x + 54, y + h - 12, 6, 5);

    // Retro Beige CRT Monitor
    const crtX = x + 20;
    const crtY = y + 8;
    const crtW = 34;
    const crtH = 26;

    // Monitor Stand
    c.fillStyle = "#a8a29e";
    c.fillRect(crtX + 11, crtY + crtH, 12, 4);
    c.fillRect(crtX + 8, crtY + crtH + 4, 18, 2);

    // Monitor Body (Classic 90s Beige/Gray)
    c.fillStyle = "#78716c";
    c.fillRect(crtX - 1, crtY - 1, crtW + 2, crtH + 2);
    c.fillStyle = "#d6d3d1";
    c.fillRect(crtX, crtY, crtW, crtH);

    // CRT Screen Bezel
    c.fillStyle = "#292524";
    c.fillRect(crtX + 3, crtY + 3, crtW - 6, crtH - 6);

    // Phosphor Screen
    const isWorking = agent.visualState === "execucao";
    const isAlert = agent.visualState === "alerta";
    const isWaiting = agent.visualState === "espera";

    let screenColor = "#022c22"; // dormant dark green
    if (isWorking) {
      screenColor = "#064e3b"; // glowing active green
    } else if (isAlert) {
      screenColor = "#713f12"; // glowing alert amber
    } else if (isWaiting) {
      screenColor = "#3b0764"; // glowing purple
    }

    c.fillStyle = screenColor;
    c.fillRect(crtX + 5, crtY + 5, crtW - 10, crtH - 10);

    // Screen scanlines / Matrix code
    if (isWorking) {
      c.fillStyle = "#34d399";
      const lineOffset = (t * 0.05) % 8;
      c.fillRect(crtX + 7, crtY + 7 + (lineOffset % 10), 16, 1);
      c.fillRect(crtX + 7, crtY + 11 + ((lineOffset + 4) % 10), 12, 1);
      c.fillRect(crtX + 7, crtY + 14, 14, 1);
    } else if (isAlert) {
      c.fillStyle = "#facc15";
      c.fillRect(crtX + crtW * 0.5 - 2, crtY + 8, 4, 6);
      c.fillRect(crtX + crtW * 0.5 - 2, crtY + 16, 4, 2);
    } else if (isWaiting) {
      c.fillStyle = "#e9d5ff";
      c.fillRect(crtX + crtW * 0.5 - 2, crtY + 7, 4, 8);
      c.fillRect(crtX + crtW * 0.5 - 2, crtY + 16, 4, 2);
    } else {
      // Idle command prompt cursor
      c.fillStyle = "#10b981";
      if (Math.floor(t * 0.002) % 2 === 0) {
        c.fillRect(crtX + 7, crtY + 8, 3, 4);
      }
    }

    // Station Specific Accessories
    if (agent.id === "coordinator") {
      // Gold nameplate & Telephone
      c.fillStyle = "#f59e0b";
      c.fillRect(x + w - 30, y + 10, 22, 8);
      c.fillStyle = "#fef08a";
      c.fillRect(x + w - 28, y + 12, 18, 4);

      // Desk phone
      c.fillStyle = "#1e293b";
      c.fillRect(x + w - 24, y + 26, 14, 12);
      c.fillStyle = "#38bdf8";
      c.fillRect(x + w - 22, y + 28, 4, 3);
    } else if (agent.id === "runner") {
      // Coffee mug & sticky notes
      c.fillStyle = "#f8fafc";
      c.fillRect(x + w - 20, y + 12, 8, 8);
      c.fillStyle = "#b45309";
      c.fillRect(x + w - 19, y + 13, 6, 2);

      // Yellow sticky note
      c.fillStyle = "#fef08a";
      c.fillRect(x + w - 26, y + 28, 10, 10);
    } else if (agent.id === "broker") {
      // Smartphone & Router/Modem with blinking LEDs
      c.fillStyle = "#0f172a";
      c.fillRect(x + w - 22, y + 14, 8, 14);
      c.fillStyle = "#22c55e"; // green WAHA dot
      c.fillRect(x + w - 19, y + 16, 2, 2);

      // Router
      c.fillStyle = "#334155";
      c.fillRect(x + w - 28, y + 34, 18, 8);
      c.fillStyle = Math.floor(t * 0.005) % 2 === 0 ? "#10b981" : "#06b6d4";
      c.fillRect(x + w - 26, y + 36, 2, 2);
      c.fillRect(x + w - 22, y + 36, 2, 2);
    } else if (agent.id === "auditor") {
      // Audit ledger & Magnifying glass
      c.fillStyle = "#1e293b";
      c.fillRect(x + w - 28, y + 14, 20, 16);
      c.fillStyle = "#f8fafc";
      c.fillRect(x + w - 26, y + 16, 16, 12);
      c.fillStyle = "#3b82f6";
      c.fillRect(x + w - 24, y + 18, 12, 2);
    } else if (agent.id === "devices") {
      // Breadboard with flashing LEDs & Oscilloscope
      c.fillStyle = "#f8fafc";
      c.fillRect(x + w - 28, y + 14, 18, 10);
      c.fillStyle = "#ef4444";
      c.fillRect(x + w - 26, y + 16, 3, 3);
      c.fillStyle = "#10b981";
      c.fillRect(x + w - 20, y + 16, 3, 3);
      c.fillStyle = "#3b82f6";
      c.fillRect(x + w - 14, y + 16, 3, 3);
    }
  }

  // Draw Animated Pixel Agent Avatar
  function drawAgent(c, agent, t) {
    // Determine position based on state:
    // If in repouso, the agent may relax at the desk or visit the lounge!
    // For visual clarity, each agent sits at their workstation when active/waiting/alert,
    // and when repouso, they sit at their desk comfortably or are in the lounge.
    const isWorking = agent.visualState === "execucao";
    const isAlert = agent.visualState === "alerta";
    const isWaiting = agent.visualState === "espera";

    // Coordinates: Default to desk position
    let px = agent.pos.x;
    let py = agent.pos.y;

    // Gentle breathing offset
    const breathe = Math.sin(t * 0.004 + (agent.pos.x % 5)) * 1.5;

    // Drop Shadow
    c.fillStyle = "rgba(0, 0, 0, 0.45)";
    c.beginPath();
    c.ellipse(px, py + 18, 10, 4, 0, 0, Math.PI * 2);
    c.fill();

    // Office Chair / Stool
    c.fillStyle = "#1e293b";
    c.fillRect(px - 9, py + 8, 18, 8);
    c.fillStyle = "#0f172a";
    c.fillRect(px - 2, py + 14, 4, 5);

    // Legs / Pants
    c.fillStyle = "#1e293b";
    c.fillRect(px - 6, py + 6, 5, 8);
    c.fillRect(px + 1, py + 6, 5, 8);

    // Shoes
    c.fillStyle = "#0f172a";
    c.fillRect(px - 7, py + 13, 6, 3);
    c.fillRect(px + 1, py + 13, 6, 3);

    // Torso / Shirt
    c.fillStyle = agent.shirtColor;
    c.fillRect(px - 8, py - 6 + breathe, 16, 13);

    // Shirt collar / detail
    c.fillStyle = "#f8fafc";
    c.fillRect(px - 2, py - 6 + breathe, 4, 4);

    // Arms & Hands
    if (isWorking) {
      // Rapid animated typing hands
      const armAnim = Math.sin(t * 0.02) > 0 ? 1 : -1;
      c.fillStyle = agent.shirtColor;
      c.fillRect(px - 11, py - 4 + breathe, 4, 8);
      c.fillRect(px + 7, py - 4 + breathe, 4, 8);
      c.fillStyle = agent.skinColor;
      c.fillRect(px - 9, py + 4 + armAnim, 4, 3);
      c.fillRect(px + 5, py + 4 - armAnim, 4, 3);
    } else if (isWaiting) {
      // Waving hands requesting HITL attention!
      const wave = Math.sin(t * 0.01) * 3;
      c.fillStyle = agent.shirtColor;
      c.fillRect(px - 11, py - 7 + wave, 4, 7);
      c.fillRect(px + 7, py - 7 - wave, 4, 7);
      c.fillStyle = agent.skinColor;
      c.fillRect(px - 11, py - 10 + wave, 4, 4);
      c.fillRect(px + 7, py - 10 - wave, 4, 4);
    } else {
      // Resting arms at side / desk
      c.fillStyle = agent.shirtColor;
      c.fillRect(px - 10, py - 4 + breathe, 4, 8);
      c.fillRect(px + 6, py - 4 + breathe, 4, 8);
      c.fillStyle = agent.skinColor;
      c.fillRect(px - 10, py + 4 + breathe, 4, 3);
      c.fillRect(px + 6, py + 4 + breathe, 4, 3);
    }

    // Head
    c.fillStyle = agent.skinColor;
    c.fillRect(px - 7, py - 18 + breathe, 14, 12);

    // Eyes
    c.fillStyle = "#0f172a";
    if (isWaiting) {
      // Wide open eyes
      c.fillRect(px - 5, py - 14 + breathe, 3, 3);
      c.fillRect(px + 2, py - 14 + breathe, 3, 3);
    } else if (isWorking) {
      // Focused eyes
      c.fillRect(px - 4, py - 13 + breathe, 2, 2);
      c.fillRect(px + 2, py - 13 + breathe, 2, 2);
    } else {
      // Normal blinking eyes
      const isBlinking = Math.floor(t * 0.002 + (px % 7)) % 8 === 0;
      if (isBlinking) {
        c.fillRect(px - 5, py - 12 + breathe, 3, 1);
        c.fillRect(px + 2, py - 12 + breathe, 3, 1);
      } else {
        c.fillRect(px - 5, py - 13 + breathe, 3, 2);
        c.fillRect(px + 2, py - 13 + breathe, 3, 2);
      }
    }

    // Hair
    c.fillStyle = agent.hairColor;
    c.fillRect(px - 8, py - 22 + breathe, 16, 5);
    c.fillRect(px - 8, py - 18 + breathe, 3, 6);
    c.fillRect(px + 5, py - 18 + breathe, 3, 6);

    // Agent Specific Accessories
    if (agent.id === "coordinator") {
      // Glasses
      c.fillStyle = "#f59e0b";
      c.fillRect(px - 6, py - 14 + breathe, 4, 1);
      c.fillRect(px + 2, py - 14 + breathe, 4, 1);
      c.fillRect(px - 2, py - 14 + breathe, 4, 1);
    } else if (agent.id === "runner") {
      // Green Cap / Headphones
      c.fillStyle = "#047857";
      c.fillRect(px - 9, py - 23 + breathe, 18, 4);
      c.fillRect(px - 4, py - 24 + breathe, 12, 3);
    } else if (agent.id === "broker") {
      // Headset microphone
      c.fillStyle = "#0284c7";
      c.fillRect(px + 6, py - 20 + breathe, 2, 10);
      c.fillRect(px + 3, py - 10 + breathe, 5, 2);
    }

    // Overhead Status Indicators
    if (isWaiting) {
      // Bouncing glowing purple bubble (!)
      const bounce = Math.sin(t * 0.008) * 4;
      const bubbleY = py - 36 + bounce;

      // Glow halo
      c.fillStyle = "rgba(168, 85, 247, 0.4)";
      c.beginPath();
      c.arc(px, bubbleY, 13, 0, Math.PI * 2);
      c.fill();

      // Bubble frame
      c.fillStyle = "#7e22ce";
      c.fillRect(px - 10, bubbleY - 8, 20, 16);
      c.fillStyle = "#c084fc";
      c.fillRect(px - 8, bubbleY - 6, 16, 12);
      c.fillStyle = "#581c87";
      c.fillRect(px - 2, bubbleY + 8, 4, 4); // speech pointer

      // Exclamation Mark
      c.fillStyle = "#ffffff";
      c.fillRect(px - 2, bubbleY - 4, 4, 5);
      c.fillRect(px - 2, bubbleY + 2, 4, 2);
    } else if (isAlert) {
      // Bouncing yellow alert triangle [!]
      const bounce = Math.sin(t * 0.008) * 3;
      const alertY = py - 34 + bounce;

      c.fillStyle = "#f59e0b";
      c.beginPath();
      c.moveTo(px, alertY - 8);
      c.lineTo(px + 9, alertY + 6);
      c.lineTo(px - 9, alertY + 6);
      c.fill();

      c.fillStyle = "#000000";
      c.fillRect(px - 1, alertY - 3, 2, 4);
      c.fillRect(px - 1, alertY + 3, 2, 2);
    } else if (isWorking) {
      // Green gear / lightning spark
      const sparkY = py - 30;
      c.fillStyle = "#34d399";
      c.fillRect(px - 1, sparkY - 3, 2, 6);
      c.fillRect(px - 3, sparkY - 1, 6, 2);
    } else {
      // Dormant floating 'zZz' or coffee
      const zOffset = (t * 0.002) % 1;
      const zx = px + 8 + Math.sin(zOffset * 4) * 2;
      const zy = py - 26 - zOffset * 10;
      c.fillStyle = "rgba(148, 163, 184, " + (1 - zOffset) + ")";
      c.font = "9px monospace";
      c.fillText("zZz", zx, zy);
    }

    // Name Label Pill under agent
    c.fillStyle = "rgba(2, 6, 23, 0.85)";
    c.fillRect(px - 28, py + 22, 56, 12);
    c.fillStyle = "#ffffff";
    c.fillRect(px - 28, py + 22, 56, 1);
    c.fillStyle = agent.color;
    c.fillRect(px - 26, py + 25, 4, 6);
    c.fillStyle = "#f8fafc";
    c.font = "bold 8px monospace";
    c.textAlign = "center";
    c.fillText(agent.name.split(" ")[0].toUpperCase(), px + 3, py + 31);
    c.textAlign = "start";
  }

  // Draw Selection / Hover Box
  function drawSelectionOutline(c, entity) {
    if (!entity) return;
    const { x, y, w, h } = entity.desk || { x: entity.pos.x - 20, y: entity.pos.y - 30, w: 40, h: 50 };
    c.strokeStyle = "#38bdf8";
    c.lineWidth = 2;
    c.strokeRect(x - 4, y - 4, w + 8, h + 8);

    // Glowing corner brackets
    c.fillStyle = "#38bdf8";
    const pad = 6;
    c.fillRect(x - pad, y - pad, 6, 2);
    c.fillRect(x - pad, y - pad, 2, 6);
    c.fillRect(x + w + pad - 6, y - pad, 6, 2);
    c.fillRect(x + w + pad - 2, y - pad, 2, 6);
    c.fillRect(x - pad, y + h + pad - 2, 6, 2);
    c.fillRect(x - pad, y + h + pad - 6, 2, 6);
    c.fillRect(x + w + pad - 6, y + h + pad - 2, 6, 2);
    c.fillRect(x + w + pad - 2, y + h + pad - 6, 2, 6);
  }

  // Master Render Frame
  function render(time) {
    if (!ctx) return;
    animTime = time;

    // Clear Canvas
    ctx.clearRect(0, 0, 960, 540);

    // 1. Flooring
    drawWoodFloor(ctx, 0, 90, 580, 450); // Left Room
    drawCheckeredFloor(ctx, 580, 180, 20, 200); // Doorway Threshold
    drawLoungeFloor(ctx, 600, 90, 360, 450); // Right Room (Lounge)

    // 2. Walls and Architecture
    drawWalls(ctx);

    // 3. Wall Furniture & Decor
    // Left Room Bookshelves & Wall Decor
    drawBookshelf(ctx, 30, 10, 100, 74);
    drawWallClock(ctx, 165, 45, time);
    drawBookshelf(ctx, 200, 10, 100, 74);
    drawWallArt(ctx, 330, 20, 70, 48, "cert");
    drawBookshelf(ctx, 430, 10, 90, 74);

    // Right Room (Lounge) Wall Paintings
    drawWallArt(ctx, 660, 18, 90, 52, "landscape");
    drawWallArt(ctx, 790, 18, 80, 52, "coffee");

    // 4. Room Plants & Props
    drawPlant(ctx, 20, 110, "ficus");
    drawPlant(ctx, 20, 510, "monstera");
    drawPlant(ctx, 550, 510, "ficus");
    drawWastebasket(ctx, 50, 300);

    // Lounge Furniture & Props
    drawWaterCooler(ctx, 920, 130, time);
    drawSofa(ctx, 700, 180, 170, 55, "down");
    drawCoffeeTable(ctx, 735, 275, 100, 45, time);
    drawSofa(ctx, 700, 355, 170, 55, "up");
    drawPlant(ctx, 640, 510, "monstera");
    drawPlant(ctx, 930, 510, "ficus");

    // 5. Workstations & Desks
    Object.values(AGENTS).forEach((agent) => {
      drawDesk(ctx, agent.desk, agent, time);
    });

    // 6. Agent Avatars
    Object.values(AGENTS).forEach((agent) => {
      drawAgent(ctx, agent, time);
    });

    // 7. Hover Outline
    if (hoveredEntity) {
      drawSelectionOutline(ctx, hoveredEntity);
    }

    requestAnimationFrame(render);
  }

  // =========================================================================
  // 5. PIXEL ART PORTRAIT RENDERER (FOR RPG DIALOGUE WINDOW)
  // =========================================================================
  function renderPortrait(agent) {
    if (!pCtx) return;
    pCtx.clearRect(0, 0, 72, 72);

    // Dark Background with subtle role gradient
    pCtx.fillStyle = "#090d16";
    pCtx.fillRect(0, 0, 72, 72);

    // Collar / Shirt
    pCtx.fillStyle = agent.shirtColor;
    pCtx.fillRect(16, 46, 40, 26);
    pCtx.fillStyle = "#f8fafc";
    pCtx.fillRect(32, 46, 8, 12);

    // Neck
    pCtx.fillStyle = agent.skinColor;
    pCtx.fillRect(28, 40, 16, 8);

    // Head
    pCtx.fillStyle = agent.skinColor;
    pCtx.fillRect(20, 16, 32, 28);

    // Eyes
    pCtx.fillStyle = "#0f172a";
    pCtx.fillRect(26, 26, 6, 5);
    pCtx.fillRect(40, 26, 6, 5);
    pCtx.fillStyle = "#ffffff";
    pCtx.fillRect(28, 27, 2, 2);
    pCtx.fillRect(42, 27, 2, 2);

    // Eyebrows
    pCtx.fillStyle = agent.hairColor;
    pCtx.fillRect(25, 23, 8, 2);
    pCtx.fillRect(39, 23, 8, 2);

    // Mouth
    pCtx.fillStyle = "#7f1d1d";
    pCtx.fillRect(32, 38, 8, 2);

    // Hair
    pCtx.fillStyle = agent.hairColor;
    pCtx.fillRect(18, 10, 36, 10);
    pCtx.fillRect(16, 16, 6, 18);
    pCtx.fillRect(50, 16, 6, 18);

    // Accessories
    if (agent.id === "coordinator") {
      // Glasses
      pCtx.strokeStyle = "#f59e0b";
      pCtx.lineWidth = 2;
      pCtx.strokeRect(24, 24, 10, 8);
      pCtx.strokeRect(38, 24, 10, 8);
      pCtx.beginPath();
      pCtx.moveTo(34, 28);
      pCtx.lineTo(38, 28);
      pCtx.stroke();
    } else if (agent.id === "runner") {
      // Green Cap
      pCtx.fillStyle = "#047857";
      pCtx.fillRect(14, 8, 44, 8);
      pCtx.fillRect(12, 12, 48, 4);
    } else if (agent.id === "broker") {
      // Headset
      pCtx.fillStyle = "#0284c7";
      pCtx.fillRect(14, 18, 4, 14);
      pCtx.fillRect(18, 12, 36, 3);
      pCtx.fillRect(14, 32, 12, 3);
      pCtx.fillStyle = "#22c55e";
      pCtx.fillRect(24, 31, 4, 4);
    } else if (agent.id === "devices") {
      // Safety goggles
      pCtx.fillStyle = "#ea580c";
      pCtx.fillRect(20, 22, 32, 3);
      pCtx.fillStyle = "#fef08a";
      pCtx.fillRect(24, 25, 8, 6);
      pCtx.fillRect(40, 25, 8, 6);
    }
  }

  // =========================================================================
  // 6. RETRO RPG DIALOGUE BOX CONTROLLER
  // =========================================================================
  function openDialogueModal(agent) {
    if (!modal) return;
    activeAgentModal = agent;
    audio.playSelect();

    modalAgentTitle.textContent = `AGENTE: ${agent.name.toUpperCase()}`;
    modalAgentName.textContent = agent.name;
    modalAgentRole.textContent = agent.role;

    // Status Pill
    modalStatusPill.className = `status-pill ${agent.visualState}`;
    const statusLabels = {
      repouso: "🟢 REPOUSO",
      alerta: "🟡 ALERTA",
      execucao: "🔵 EXECUÇÃO",
      espera: "🟣 ESPERA (HITL)",
    };
    modalStatusPill.textContent = statusLabels[agent.visualState] || "🟢 REPOUSO";

    // Speech Text
    const speech = agent.dialogues[agent.loreIdx % agent.dialogues.length];
    modalSpeechText.textContent = speech;

    // Render Portrait
    renderPortrait(agent);

    // Inspect Active Tasks and Pending Approvals
    updateModalTaskInfo(agent);

    modal.style.display = "flex";
  }

  function updateModalTaskInfo(agent) {
    // Check if there is an active task for this station
    const stationTasks = (systemState.tasks || []).filter(
      (t) => t.project_id === agent.station || t.project_id === "agrosense"
    );

    const pendingApproval = (systemState.pending_approvals || []).find(
      (p) => p.project_id === agent.station || p.project_id === "agrosense"
    );

    if (pendingApproval) {
      modalTaskId.textContent = pendingApproval.task_id;
      modalPlanHashRow.style.display = "flex";
      modalPlanHash.textContent = pendingApproval.plan_hash || "RFC 8785 Hash";
      modalChallengeRow.style.display = "flex";
      modalChallengeToken.textContent = pendingApproval.challenge_token || "chk_token";
      modalApprovalBox.style.display = "block";
      modalStatusPill.className = "status-pill espera";
      modalStatusPill.textContent = "🟣 ESPERA (HITL)";
      modalSpeechText.textContent =
        "⚠️ ATENÇÃO: Plano gerado aguardando autorização humana (GOV-006 / Ed25519) para prosseguir!";
    } else if (stationTasks.length > 0) {
      const currentTask = stationTasks[stationTasks.length - 1];
      modalTaskId.textContent = `${currentTask.id} (${currentTask.title || currentTask.state})`;
      modalPlanHashRow.style.display = currentTask.plan_hash ? "flex" : "none";
      modalPlanHash.textContent = currentTask.plan_hash || "";
      modalChallengeRow.style.display = "none";
      modalApprovalBox.style.display = "none";
    } else {
      modalTaskId.textContent = "Nenhuma pendência na fila";
      modalPlanHashRow.style.display = "none";
      modalChallengeRow.style.display = "none";
      modalApprovalBox.style.display = "none";
    }
  }

  function closeDialogueModal() {
    if (!modal) return;
    modal.style.display = "none";
    activeAgentModal = null;
    audio.playBlip();
  }

  // =========================================================================
  // 7. BACKEND API INTEGRATION & HITL APPROVAL FLOW
  // =========================================================================
  async function fetchState() {
    try {
      const resp = await fetch("/api/office/state");
      if (!resp.ok) return;
      const data = await resp.json();
      systemState = data;

      // Update HUD Badges
      if (valSupabase) valSupabase.textContent = "CONECTADO";
      if (valWaha) valWaha.textContent = "ONLINE (NOWEB)";
      if (valFindings) valFindings.textContent = `${data.hud?.findings_count || 0} ACHADOS`;
      if (valWorkers) valWorkers.textContent = "ATIVO";

      // Map station states to agent visual states
      const stations = data.stations || {};
      const pendingApprovals = data.pending_approvals || [];
      const hasApprovals = pendingApprovals.length > 0;

      // AgroSense Station drives Developer (Runner)
      if (stations.agrosense) {
        AGENTS.runner.visualState = stations.agrosense.state || "repouso";
      }

      // If pending approvals exist, Runner, Coordinator, and Broker show HITL waiting
      if (hasApprovals) {
        AGENTS.runner.visualState = "espera";
        AGENTS.coordinator.visualState = "espera";
        AGENTS.broker.visualState = "espera";
      } else {
        if (AGENTS.coordinator.visualState === "espera") {
          AGENTS.coordinator.visualState = "repouso";
        }
        if (AGENTS.broker.visualState === "espera") {
          AGENTS.broker.visualState = "repouso";
        }
      }

      // Sync active modal if open
      if (activeAgentModal && modal.style.display === "flex") {
        updateModalTaskInfo(activeAgentModal);
      }
    } catch (err) {
      console.warn("[VIBECRAFT] Erro ao sincronizar estado:", err);
    }
  }

  // Trigger Simulated Anomaly (AgroSense)
  async function triggerAnomaly() {
    try {
      audio.playAlert();
      logConsole("⚡ Disparando anomalia simulada no sensor de umidade (AgroSense)...", "warn");
      btnTriggerAnomaly.disabled = true;
      btnTriggerAnomaly.textContent = "⏳ PROCESSANDO...";

      const resp = await fetch("/api/office/trigger", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ project_id: "agrosense" }),
      });

      const res = await resp.json();
      if (res.success) {
        logConsole(
          `🔔 Anomalia registrada! Tarefa: ${res.task_id} aguardando aprovação humana (Ed25519).`,
          "hitl"
        );
        await fetchState();
        // Automatically open dialogue modal for the runner
        openDialogueModal(AGENTS.runner);
      } else {
        logConsole(`❌ Falha ao disparar anomalia: ${res.error || "Desconhecido"}`, "error");
      }
    } catch (err) {
      logConsole(`❌ Erro de conexão com /api/office/trigger: ${err.message}`, "error");
    } finally {
      btnTriggerAnomaly.disabled = false;
      btnTriggerAnomaly.textContent = "⚡ SIMULAR ANOMALIA AGROSENSE";
    }
  }

  // Cryptographic Ed25519 HITL Approval
  async function approveTask() {
    const pendingApproval = (systemState.pending_approvals || [])[0];
    if (!pendingApproval) {
      logConsole("ℹ️ Nenhuma aprovação pendente encontrada.", "info");
      return;
    }

    try {
      modalBtnApprove.disabled = true;
      modalBtnApprove.textContent = "⏳ ASSINANDO COM ED25519...";
      logConsole(`🔐 Assinando desafio criptográfico para tarefa ${pendingApproval.task_id}...`, "hitl");

      const resp = await fetch("/api/office/approve", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          task_id: pendingApproval.task_id,
          decision: "approved",
        }),
      });

      const res = await resp.json();
      if (res.success) {
        audio.playFanfare();
        logConsole(
          `✅ Tarefa ${pendingApproval.task_id} aprovada com sucesso! Worktree executado no AgyRunner.`,
          "success"
        );
        AGENTS.runner.visualState = "repouso";
        AGENTS.coordinator.visualState = "repouso";
        AGENTS.broker.visualState = "repouso";
        await fetchState();
        closeDialogueModal();
      } else {
        logConsole(`❌ Falha na autorização: ${res.error || "Assinatura rejeitada"}`, "error");
      }
    } catch (err) {
      logConsole(`❌ Erro ao enviar aprovação: ${err.message}`, "error");
    } finally {
      if (modalBtnApprove) {
        modalBtnApprove.disabled = false;
        modalBtnApprove.textContent = "🔐 ASSINAR E APROVAR PLANO (Ed25519)";
      }
    }
  }

  // =========================================================================
  // 8. EVENT LISTENERS & INTERACTION HANDLING
  // =========================================================================
  function getCanvasCoords(evt) {
    if (!canvas) return { x: 0, y: 0 };
    const rect = canvas.getBoundingClientRect();
    const scaleX = canvas.width / rect.width;
    const scaleY = canvas.height / rect.height;
    return {
      x: (evt.clientX - rect.left) * scaleX,
      y: (evt.clientY - rect.top) * scaleY,
    };
  }

  function findEntityAt(x, y) {
    for (const agent of Object.values(AGENTS)) {
      // Check Desk Bounds
      const { desk, pos } = agent;
      if (
        x >= desk.x - 4 &&
        x <= desk.x + desk.w + 4 &&
        y >= desk.y - 4 &&
        y <= desk.y + desk.h + 4
      ) {
        return agent;
      }
      // Check Avatar Bounds
      if (Math.hypot(x - pos.x, y - pos.y) < 22) {
        return agent;
      }
    }
    return null;
  }

  if (canvas) {
    canvas.addEventListener("mousemove", (evt) => {
      const { x, y } = getCanvasCoords(evt);
      const entity = findEntityAt(x, y);
      hoveredEntity = entity;

      if (entity && tooltip) {
        canvas.style.cursor = "pointer";
        tooltip.style.display = "block";
        tooltip.style.left = `${evt.pageX + 14}px`;
        tooltip.style.top = `${evt.pageY - 10}px`;
        tooltip.innerHTML = `<strong>${entity.name}</strong><br><span style="color:#38bdf8;">${entity.role}</span>`;
      } else if (tooltip) {
        canvas.style.cursor = "crosshair";
        tooltip.style.display = "none";
      }
    });

    canvas.addEventListener("mouseleave", () => {
      hoveredEntity = null;
      if (tooltip) tooltip.style.display = "none";
    });

    canvas.addEventListener("click", (evt) => {
      const { x, y } = getCanvasCoords(evt);
      const entity = findEntityAt(x, y);
      if (entity) {
        openDialogueModal(entity);
      }
    });
  }

  // HUD Action Triggers
  if (btnTriggerAnomaly) {
    btnTriggerAnomaly.addEventListener("click", () => {
      triggerAnomaly();
    });
  }

  if (btnToggleSound) {
    btnToggleSound.addEventListener("click", () => {
      const isSoundOn = audio.toggle();
      btnToggleSound.textContent = isSoundOn ? "🔊 SOM: ON" : "🔇 SOM: OFF";
      audio.playBlip();
    });
  }

  if (btnClearLogs && consoleStream) {
    btnClearLogs.addEventListener("click", () => {
      consoleStream.innerHTML = "";
      logConsole("🧹 Console limpo pelo operador.", "info");
      audio.playBlip();
    });
  }

  // RPG Modal Action Triggers
  if (modalCloseBtn) {
    modalCloseBtn.addEventListener("click", closeDialogueModal);
  }
  if (modalBtnDismiss) {
    modalBtnDismiss.addEventListener("click", closeDialogueModal);
  }

  if (modalBtnTalk) {
    modalBtnTalk.addEventListener("click", () => {
      if (!activeAgentModal) return;
      activeAgentModal.loreIdx++;
      const speech =
        activeAgentModal.dialogues[activeAgentModal.loreIdx % activeAgentModal.dialogues.length];
      modalSpeechText.textContent = speech;
      audio.playBlip();
    });
  }

  if (modalBtnTrigger) {
    modalBtnTrigger.addEventListener("click", () => {
      triggerAnomaly();
    });
  }

  if (modalBtnLogs) {
    modalBtnLogs.addEventListener("click", () => {
      if (!activeAgentModal) return;
      logConsole(
        `📜 [INSPEÇÃO] Agente: ${activeAgentModal.name} | Estado: ${activeAgentModal.visualState} | Estação: ${activeAgentModal.station}`,
        "info"
      );
      audio.playSelect();
    });
  }

  if (modalBtnApprove) {
    modalBtnApprove.addEventListener("click", () => {
      approveTask();
    });
  }

  // Keyboard Shortcuts
  window.addEventListener("keydown", (evt) => {
    if (evt.key === "Escape" && modal && modal.style.display === "flex") {
      closeDialogueModal();
    }
  });

  // Digital Clock Updater
  setInterval(() => {
    if (statusClock) {
      statusClock.textContent = `${new Date().toUTCString().split(" ")[4]} UTC`;
    }
  }, 1000);

  // Initialize
  logConsole("🚀 Inicializando motor visual 2D Pixel-Art (Top-Down Virtual Office)...", "info");
  fetchState();
  setInterval(fetchState, 2500);
  requestAnimationFrame(render);
})();
