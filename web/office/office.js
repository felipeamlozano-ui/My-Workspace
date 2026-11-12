/**
 * ============================================================================
 * AGENTIC HQ — 3D MULTI-FLOOR CORPORATE BUILDING & VIBECRAFT OFFICE
 * Powered by Local Vendored Three.js (r128) — Zero External CDN Dependency
 * ============================================================================
 * Features:
 * 1. 3D Campus & Exterior (`Fachada` mode):
 *    - Green grounds, asphalt roads with white lane markings, moving 3D low-poly
 *      cars on roads, side parking lot with parked cars, 38 3D low-poly trees,
 *      streetlamps, front reflective blue pool with benches, distant city
 *      buildings in soft fog.
 *    - 3-story modern architectural glass-and-concrete HQ building with dark
 *      window mullions, transparent reflective glass curtains, rooftop solar
 *      panels, rooftop wooden lounge terrace with umbrellas/tables, and 3D
 *      rooftop sign `AGENTIC HQ`.
 * 2. Floor Cutaway System (`Térreo`, `1º andar`, `2º andar`):
 *    - Top center floating pill selector + bottom `Entrar no prédio` CTA.
 *    - Smooth dollhouse cutaway hiding upper floors/roof and gliding camera (`lerp`).
 *    - Open-plan porcelain floors + warm wood-floored rooms, internal glass
 *      partition walls, staircase shaft on the left, rows of 3D desks with
 *      monitors, chairs, and 56 humanoid 3D AI agents across 9 department rooms.
 *    - Agents animate in 3D (typing at desks, walking in corridors, glowing
 *      status indicators) with 2D projected floating overhead badges & room banners.
 * 3. UI Overlays & API Integration:
 *    - Top-left dark glass panel (`DEPARTAMENTOS`) with 9 departments, agent counts,
 *      status dots, and summary metrics (Total, Working, Waiting Approval).
 *    - Raycaster click on any 3D agent or desk opens the 3D Agent Inspector Card
 *      & Command Modal (`POST /api/office/command`, `/api/office/trigger`,
 *      `/api/office/approve`).
 *    - Custom smooth Spherical Orbit / Pan / Wheel Zoom camera controller.
 */

(function () {
  "use strict";

  // ---------------------------------------------------------------------------
  // 1. ARCHITECTURAL & ORGANIZATIONAL CONSTANTS (3 FLOORS, 9 DEPARTMENTS, 56 AGENTS)
  // ---------------------------------------------------------------------------

  const FLOOR_HEIGHT = 4.2;
  const BUILDING_WIDTH = 34;
  const BUILDING_DEPTH = 22;
  const ANNEX_OFFSET_X = 46;

  const FLOOR_META = {
    fachada: {
      id: "fachada",
      label: "Fachada",
      index: -1,
      camTarget: { x: 20, y: 6.0, z: 2 },
      camSpherical: { radius: 66, phi: 1.05, theta: 0.45 },
    },
    terreo: {
      id: "terreo",
      label: "Térreo",
      index: 0,
      yBase: 0,
      camTarget: { x: 0, y: 1.2, z: 0 },
      camSpherical: { radius: 27, phi: 0.78, theta: 0.35 },
    },
    andar_1: {
      id: "andar_1",
      label: "1º andar",
      index: 1,
      yBase: FLOOR_HEIGHT,
      camTarget: { x: 0, y: FLOOR_HEIGHT + 1.2, z: 0 },
      camSpherical: { radius: 27, phi: 0.78, theta: 0.35 },
    },
    andar_2: {
      id: "andar_2",
      label: "2º andar",
      index: 2,
      yBase: FLOOR_HEIGHT * 2,
      camTarget: { x: 0, y: FLOOR_HEIGHT * 2 + 1.2, z: 0 },
      camSpherical: { radius: 27, phi: 0.78, theta: 0.35 },
    },
  };

  const BUILDING_VIEW_META = {
    campus: {
      camTarget: { x: 20, y: 6.0, z: 2 },
      camSpherical: { radius: 66, phi: 1.05, theta: 0.45 },
    },
    hq1: {
      camTarget: { x: 0, y: 5.5, z: 2 },
      camSpherical: { radius: 46, phi: 1.05, theta: 0.58 },
    },
    annex: {
      camTarget: { x: ANNEX_OFFSET_X, y: 5.5, z: 2 },
      camSpherical: { radius: 46, phi: 1.05, theta: 0.58 },
    },
  };

  /**
   * 9 Canonical Departments across 3 Floors (Total = 56 Humanoid Agents)
   * Floor 0 (Térreo): 6 + 6 + 6 = 18 agents
   * Floor 1 (1º Andar): 12 + 6 + 6 = 24 agents
   * Floor 2 (2º Andar): 5 + 5 + 4 = 14 agents
   * Total = 18 + 24 + 14 = 56 agents.
   */
  const DEPARTMENTS_CONFIG = [
    // ==================== TÉRREO (FLOOR 0) ====================
    {
      id: "recepcao_waha",
      name: "Recepção & Canais (WAHA)",
      shortName: "Recepção & WAHA",
      floorId: "terreo",
      floorIndex: 0,
      floorLabel: "Térreo",
      projectId: "tupilingo",
      color: "#10b981",
      accentHex: 0x10b981,
      floorStyle: "porcelain",
      bounds: { xMin: -12.0, xMax: -3.2, zMin: -9.5, zMax: 9.5 },
      center: { x: -7.6, z: 0.0 },
      agentCount: 6,
      roles: [
        "Gateway WhatsApp NOWEB",
        "Triagem de Mensagens",
        "Parser Short-Codes HITL",
        "Filtro de Quarentena 24KB",
        "Roteador de Webhooks",
        "Atendimento Multicanal",
      ],
    },
    {
      id: "automacao_dispositivos",
      name: "Automação & Dispositivos",
      shortName: "Automação & IoT",
      floorId: "terreo",
      floorIndex: 0,
      floorLabel: "Térreo",
      projectId: "agrosense",
      color: "#06b6d4",
      accentHex: 0x06b6d4,
      floorStyle: "wood",
      bounds: { xMin: -3.2, xMax: 6.4, zMin: -9.5, zMax: 9.5 },
      center: { x: 1.6, z: 0.0 },
      agentCount: 6,
      roles: [
        "Controlador de Notebook Host",
        "Coletor IoT AgroSense",
        "Agente de Sensores de Solo",
        "Automação de Dispositivos",
        "Monitor de Telemetria Edge",
        "Sincronizador de Hardware",
      ],
    },
    {
      id: "suporte_outbox",
      name: "Suporte & Operações (Outbox)",
      shortName: "Suporte & Outbox",
      floorId: "terreo",
      floorIndex: 0,
      floorLabel: "Térreo",
      building: "hq1",
      projectId: "taskosaur",
      color: "#3b82f6",
      accentHex: 0x3b82f6,
      floorStyle: "porcelain",
      bounds: { xMin: 6.4, xMax: 11.4, zMin: -9.5, zMax: 9.5 },
      center: { x: 8.9, z: 0.0 },
      agentCount: 6,
      roles: [
        "Despachante Outbox GOV-014",
        "Controle de Idempotência",
        "Gerente de Retry & Backoff",
        "Operador de Filas",
        "Monitor de Entrega",
        "Suporte Operacional",
      ],
    },
    {
      id: "navegacao_browser",
      name: "Navegação & Browser Local",
      shortName: "Browser Local",
      floorId: "terreo",
      floorIndex: 0,
      floorLabel: "Térreo",
      building: "hq1",
      projectId: "browser",
      color: "#0ea5e9",
      accentHex: 0x0ea5e9,
      floorStyle: "wood",
      bounds: { xMin: 11.4, xMax: 15.8, zMin: -9.5, zMax: 9.5 },
      center: { x: 13.6, z: 0.0 },
      agentCount: 4,
      roles: [
        "Navegador Headless Local",
        "Extrator DOM & Título",
        "Controlador de Abas Visíveis",
        "Guardião de URLs",
      ],
    },

    // ==================== 1º ANDAR (FLOOR 1) ====================
    {
      id: "engenharia_projetos",
      name: "Engenharia & Projetos",
      shortName: "Engenharia & Projetos",
      floorId: "andar_1",
      floorIndex: 1,
      floorLabel: "1º andar",
      building: "hq1",
      projectId: "agrosense",
      color: "#2563eb",
      accentHex: 0x2563eb,
      floorStyle: "wood",
      bounds: { xMin: -12.0, xMax: 1.8, zMin: -9.5, zMax: 9.5 },
      center: { x: -5.1, z: 0.0 },
      agentCount: 10,
      roles: [
        "Líder Técnico AgroSense",
        "Engenheiro AgroSense IoT",
        "Arquiteto TupiLingo NLP",
        "Dev Fullstack TupiLingo",
        "Engenheiro RuinRunner 3D",
        "Especialista CoffeInsight",
        "Analista de Dados CoffeInsight",
        "Engenheiro Taskosaur Core",
        "Dev Automação Taskosaur",
        "Dev JogoEspanhol",
        "Dev CarGame Physics",
        "Dev FlappyBird Arcade",
      ],
      projectsList: [
        "agrosense",
        "agrosense",
        "tupilingo",
        "tupilingo",
        "ruinrunner",
        "coffeinsight",
        "coffeinsight",
        "taskosaur",
        "taskosaur",
        "jogoespanhol",
        "cargame",
        "flappybird",
      ],
    },
    {
      id: "arquitetura_mcp",
      name: "Arquitetura & Contexto MCP",
      shortName: "Arquitetura & MCP",
      floorId: "andar_1",
      floorIndex: 1,
      floorLabel: "1º andar",
      projectId: "ruinrunner",
      color: "#8b5cf6",
      accentHex: 0x8b5cf6,
      floorStyle: "porcelain",
      bounds: { xMin: 1.8, xMax: 9.0, zMin: -9.5, zMax: 9.5 },
      center: { x: 5.4, z: 0.0 },
      agentCount: 6,
      roles: [
        "Indexador AST & Graphify",
        "Curador do Obsidian Vault",
        "Orquestrador de Contexto MCP",
        "Engenheiro de Worktrees Git",
        "Sintetizador de Findings",
        "Validador de Schemas",
      ],
    },
    {
      id: "estudio_criativo",
      name: "Estúdio Criativo & Voz",
      shortName: "Estúdio Criativo & Voz",
      floorId: "andar_1",
      floorIndex: 1,
      floorLabel: "1º andar",
      projectId: "jogoespanhol",
      color: "#ec4899",
      accentHex: 0xec4899,
      floorStyle: "wood",
      bounds: { xMin: 9.0, xMax: 15.8, zMin: -9.5, zMax: 9.5 },
      center: { x: 12.4, z: 0.0 },
      agentCount: 6,
      roles: [
        "Diretor de Arte 3D & Shaders",
        "Sintetizador de Voz & Áudio",
        "Designer de Interfaces HUD",
        "Animador Técnico 3D",
        "Roteirista Multimídia",
        "Especialista UX Conversacional",
      ],
    },

    // ==================== 2º ANDAR (FLOOR 2) ====================
    {
      id: "seguranca_pathguard",
      name: "Segurança & Auditoria (PathGuard)",
      shortName: "Segurança (PathGuard)",
      floorId: "andar_2",
      floorIndex: 2,
      floorLabel: "2º andar",
      projectId: "agrosense",
      color: "#f59e0b",
      accentHex: 0xf59e0b,
      floorStyle: "porcelain",
      bounds: { xMin: -12.0, xMax: -2.5, zMin: -9.5, zMax: 9.5 },
      center: { x: -7.25, z: 0.0 },
      agentCount: 6,
      roles: [
        "Guardião PathGuard GOV-004",
        "Verificador Criptográfico Ed25519",
        "Auditor RFC 8785 Plan Hash",
        "Inspetor Forense audit.jsonl",
        "Sentinela Anti-Replay GOV-009",
        "Auditor de Cheats & Client-Trust",
      ],
    },
    {
      id: "financas_custos",
      name: "Finanças & Custos (ezBookkeeping)",
      shortName: "Finanças (ezBookkeeping)",
      floorId: "andar_2",
      floorIndex: 2,
      floorLabel: "2º andar",
      projectId: "coffeinsight",
      color: "#14b8a6",
      accentHex: 0x14b8a6,
      floorStyle: "wood",
      bounds: { xMin: -2.5, xMax: 6.8, zMin: -9.5, zMax: 9.5 },
      center: { x: 2.15, z: 0.0 },
      agentCount: 5,
      roles: [
        "Auditor ezBookkeeping",
        "Controlador de Cota de Tokens",
        "Analista de ROI Operacional",
        "Gestor de Orçamento Cloud",
        "Relator Contábil Automatizado",
      ],
    },
    {
      id: "diretoria_alfred",
      name: "Diretoria & Orquestração (Alfred)",
      shortName: "Diretoria (Alfred)",
      floorId: "andar_2",
      floorIndex: 2,
      floorLabel: "2º andar",
      building: "hq1",
      projectId: "agrosense",
      color: "#a855f7",
      accentHex: 0xa855f7,
      floorStyle: "wood",
      bounds: { xMin: 6.8, xMax: 15.8, zMin: -9.5, zMax: 9.5 },
      center: { x: 11.3, z: 0.0 },
      agentCount: 5,
      roles: [
        "Alfred — Chief Orchestrator",
        "Conselheiro Constitucional P1-P10",
        "Diretor de Estratégia Autônoma",
        "Coordenador de Missões Críticas",
        "Supervisor de Delegação Paralela",
      ],
    },

    // ==================== PRÉDIO 2: AGENTIC ANNEX (x = +46, 36 AGENTES) ====================
    {
      id: "comunicacao_formatacao",
      name: "Formatação & Relatórios WhatsApp",
      shortName: "Formatação WhatsApp",
      floorId: "terreo",
      floorIndex: 0,
      floorLabel: "Térreo",
      building: "annex",
      projectId: "tupilingo",
      color: "#22c55e",
      accentHex: 0x22c55e,
      floorStyle: "porcelain",
      bounds: { xMin: -12.0, xMax: 1.8, zMin: -9.5, zMax: 9.5 },
      center: { x: -5.1, z: 0.0 },
      agentCount: 6,
      roles: [
        "Editor Executivo WhatsApp",
        "Deduplicador de Achados",
        "Classificador de Severidade",
        "Chunker Sem-Cortes 3500c",
        "Curador de Citações file:line",
        "Despachante WAHA Sequencial",
      ],
    },
    {
      id: "integracoes_externas",
      name: "Integrações Externas (Drive, GitHub & APIs)",
      shortName: "Integrações & APIs",
      floorId: "terreo",
      floorIndex: 0,
      floorLabel: "Térreo",
      building: "annex",
      projectId: "taskosaur",
      color: "#06b6d4",
      accentHex: 0x06b6d4,
      floorStyle: "wood",
      bounds: { xMin: 1.8, xMax: 15.8, zMin: -9.5, zMax: 9.5 },
      center: { x: 8.8, z: 0.0 },
      agentCount: 6,
      roles: [
        "Conector GitHub CLI",
        "Sincronizador Google Drive",
        "Gateway Webhooks Externos",
        "Monitor de Rate-Limit",
        "Adaptador REST/GraphQL",
        "Auditor de Credenciais OAuth",
      ],
    },
    {
      id: "qa_testes_continuos",
      name: "QA, Pytest & Regressão",
      shortName: "QA & Pytest",
      floorId: "andar_1",
      floorIndex: 1,
      floorLabel: "1º andar",
      building: "annex",
      projectId: "agrosense",
      color: "#3b82f6",
      accentHex: 0x3b82f6,
      floorStyle: "wood",
      bounds: { xMin: -12.0, xMax: 1.8, zMin: -9.5, zMax: 9.5 },
      center: { x: -5.1, z: 0.0 },
      agentCount: 6,
      roles: [
        "Executor Pytest Contínuo",
        "Caçador de Regressões",
        "Analista de Edge Cases",
        "Validador de Contratos API",
        "Inspetor de Cobertura",
        "Engenheiro E2E Browser",
      ],
    },
    {
      id: "dados_analytics",
      name: "Dados, Graphify & Analytics",
      shortName: "Dados & Graphify",
      floorId: "andar_1",
      floorIndex: 1,
      floorLabel: "1º andar",
      building: "annex",
      projectId: "coffeinsight",
      color: "#a855f7",
      accentHex: 0xa855f7,
      floorStyle: "porcelain",
      bounds: { xMin: 1.8, xMax: 15.8, zMin: -9.5, zMax: 9.5 },
      center: { x: 8.8, z: 0.0 },
      agentCount: 6,
      roles: [
        "Minerador Graphify AST",
        "Analista de Telemetria JSONL",
        "Detector de God-Nodes",
        "Engenheiro de Métricas",
        "Correlacionador de Logs",
        "Sintetizador de Dashboards",
      ],
    },
    {
      id: "devops_deploy",
      name: "DevOps, Docker & Infra",
      shortName: "DevOps & Docker",
      floorId: "andar_2",
      floorIndex: 2,
      floorLabel: "2º andar",
      building: "annex",
      projectId: "ruinrunner",
      color: "#f97316",
      accentHex: 0xf97316,
      floorStyle: "porcelain",
      bounds: { xMin: -12.0, xMax: 1.8, zMin: -9.5, zMax: 9.5 },
      center: { x: -5.1, z: 0.0 },
      agentCount: 6,
      roles: [
        "Orquestrador Docker",
        "Auditor de Portas & Loopback",
        "Engenheiro CI/CD",
        "Supervisor de Processos",
        "Hardening de Containers",
        "Monitor de Recursos Host",
      ],
    },
    {
      id: "pesquisa_estrategia",
      name: "Pesquisa Web & Estratégia",
      shortName: "Pesquisa & Estratégia",
      floorId: "andar_2",
      floorIndex: 2,
      floorLabel: "2º andar",
      building: "annex",
      projectId: "jogoespanhol",
      color: "#ec4899",
      accentHex: 0xec4899,
      floorStyle: "wood",
      bounds: { xMin: 1.8, xMax: 15.8, zMin: -9.5, zMax: 9.5 },
      center: { x: 8.8, z: 0.0 },
      agentCount: 6,
      roles: [
        "Pesquisador Web & Docs",
        "Analista de Benchmarks",
        "Arquiteto de Roadmap",
        "Curador de Referências",
        "Estrategista de Produto",
        "Sintetizador Executivo",
      ],
    },
  ];

  const STATE_COLORS = {
    repouso: { hex: 0x10b981, css: "#10b981", label: "OCIOSO", pill: "Ocioso" },
    execucao: { hex: 0x3b82f6, css: "#3b82f6", label: "EXECUTANDO", pill: "Executando" },
    alerta: { hex: 0xf59e0b, css: "#f59e0b", label: "ALERTA", pill: "Alerta" },
    espera: { hex: 0xa855f7, css: "#a855f7", label: "AGUARDANDO HITL", pill: "Aguardando HITL" },
  };

  // Suit/shirt palette for visual diversity across the 56 humanoid agents
  const SHIRT_PALETTE = [
    0x2563eb, 0x059669, 0x7c3aed, 0xdb2777, 0xd97706,
    0x0891b2, 0x4f46e5, 0xbe123c, 0x1e293b, 0x0d9488,
  ];
  const SKIN_PALETTE = [0xf1c27d, 0xe0ac69, 0xc68642, 0x8d5524, 0xffdbac];
  const HAIR_PALETTE = [0x1c1917, 0x451a03, 0x78350f, 0x92400e, 0x334155, 0xd97706];

  // ---------------------------------------------------------------------------
  // 2. APPLICATION RUNTIME STATE
  // ---------------------------------------------------------------------------

  const appState = {
    currentFloor: "fachada", // 'fachada' | 'terreo' | 'andar_1' | 'andar_2'
    currentBuilding: "campus", // 'campus' | 'hq1' | 'annex'
    selectedDeptId: null,
    selectedAgentId: null,
    hoveredAgentId: null,
    userToggledLiveFeed: false,
    agents: [], // 96 agent records (60 HQ1 + 36 Annex) + 3D references
    departmentsMap: {},
    cars: [], // Moving low-poly traffic cars
    floorGroups: {}, // HQ1 0, 1, 2 -> THREE.Group
    annexFloorGroups: {}, // Annex 0, 1, 2 -> THREE.Group
    roofGroup: null,
    annexRoofGroup: null,
    skybridgeGroup: null,
    skybridgeCurve: null,
    skybridgePulses: [],
    agentMessages: [],
    interBuildingLinks: [],
    facadeShellGroup: null,
    pickables: [], // Meshes for Raycaster clicking
    roomBanners: [], // Projected HTML room banners
    apiState: null,
    lastPollTime: 0,
  };

  // ---------------------------------------------------------------------------
  // 3. THREE.JS SCENE, CAMERA, RENDERER & CUSTOM ORBIT CONTROLLER
  // ---------------------------------------------------------------------------

  let scene, camera, renderer, raycaster, mouseNDC;
  const clock = new THREE.Clock();

  // Custom Spherical Orbit + Pan + Zoom Controller state
  const camCtrl = {
    target: new THREE.Vector3(0, 5.5, 2),
    desiredTarget: new THREE.Vector3(0, 5.5, 2),
    spherical: { radius: 48, phi: 1.05, theta: 0.58 },
    desiredSpherical: { radius: 48, phi: 1.05, theta: 0.58 },
    isDragging: false,
    dragMode: "orbit", // 'orbit' | 'pan'
    prevMouse: { x: 0, y: 0 },
    downMouse: { x: 0, y: 0 },
    pointerMoved: false,
  };

  function initThreeEngine() {
    const container = document.getElementById("webgl-container");

    scene = new THREE.Scene();
    scene.background = new THREE.Color(0x9bc5e8);
    scene.fog = new THREE.FogExp2(0x9bc5e8, 0.0052);

    camera = new THREE.PerspectiveCamera(
      45,
      window.innerWidth / window.innerHeight,
      0.5,
      400
    );

    renderer = new THREE.WebGLRenderer({ antialias: true, powerPreference: "high-performance" });
    renderer.setSize(window.innerWidth, window.innerHeight);
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 1.5));
    renderer.outputEncoding = THREE.sRGBEncoding;
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.08;
    renderer.shadowMap.enabled = true;
    renderer.shadowMap.type = THREE.PCFShadowMap;
    container.appendChild(renderer.domElement);

    raycaster = new THREE.Raycaster();
    mouseNDC = new THREE.Vector2();

    setupLights();
    buildCampusEnvironment();
    buildCorporateBuilding();
    initCameraEvents(renderer.domElement);

    window.addEventListener("resize", onWindowResize);
  }

  function setupLights() {
    const hemiLight = new THREE.HemisphereLight(0xffffff, 0x475569, 0.78);
    hemiLight.position.set(20, 60, 0);
    scene.add(hemiLight);

    const sunLight = new THREE.DirectionalLight(0xfffbeb, 0.96);
    sunLight.position.set(52, 68, 48);
    sunLight.castShadow = true;
    sunLight.shadow.mapSize.width = 1024;
    sunLight.shadow.mapSize.height = 1024;
    sunLight.shadow.camera.near = 10;
    sunLight.shadow.camera.far = 175;
    sunLight.shadow.camera.left = -28;
    sunLight.shadow.camera.right = 74;
    sunLight.shadow.camera.top = 34;
    sunLight.shadow.camera.bottom = -34;
    sunLight.shadow.bias = -0.0005;
    scene.add(sunLight);

    const fillLight = new THREE.DirectionalLight(0x93c5fd, 0.32);
    fillLight.position.set(-40, 35, -35);
    scene.add(fillLight);
  }

  // ---------------------------------------------------------------------------
  // 4. 3D CAMPUS & EXTERIOR ENVIRONMENT (ROADS, CARS, POOL, TREES, CITY)
  // ---------------------------------------------------------------------------

  function buildCampusEnvironment() {
    const campusGroup = new THREE.Group();
    campusGroup.name = "CampusEnvironment";

    // 1. Expansive Green Grounds
    const groundGeo = new THREE.PlaneGeometry(360, 360);
    const groundMat = new THREE.MeshLambertMaterial({ color: 0x5c9e57 });
    const ground = new THREE.Mesh(groundGeo, groundMat);
    ground.rotation.x = -Math.PI / 2;
    ground.receiveShadow = true;
    campusGroup.add(ground);

    // Concrete plaza around the HQ building
    const plazaGeo = new THREE.BoxGeometry(44, 0.16, 30);
    const plazaMat = new THREE.MeshLambertMaterial({ color: 0xdbe2ea });
    const plaza = new THREE.Mesh(plazaGeo, plazaMat);
    plaza.position.set(0, 0.08, 2);
    plaza.receiveShadow = true;
    campusGroup.add(plaza);

    // Front walkway to main avenue
    const walkGeo = new THREE.BoxGeometry(8, 0.18, 12);
    const walk = new THREE.Mesh(walkGeo, plazaMat);
    walk.position.set(0, 0.09, 17);
    walk.receiveShadow = true;
    campusGroup.add(walk);

    // 2. Asphalt Roads & White Lane Markings
    const roadMat = new THREE.MeshLambertMaterial({ color: 0x293241 });
    const lineMat = new THREE.MeshBasicMaterial({ color: 0xf8fafc });

    // Front main avenue (East-West at z = 25)
    const frontRoad = new THREE.Mesh(new THREE.BoxGeometry(220, 0.14, 9), roadMat);
    frontRoad.position.set(0, 0.07, 25);
    frontRoad.receiveShadow = true;
    campusGroup.add(frontRoad);

    // Dashed lane markings on front avenue
    for (let x = -95; x <= 95; x += 7) {
      const dash = new THREE.Mesh(new THREE.BoxGeometry(3.2, 0.16, 0.22), lineMat);
      dash.position.set(x, 0.085, 25);
      campusGroup.add(dash);
    }

    // Side avenue (North-South at x = -34)
    const sideRoad = new THREE.Mesh(new THREE.BoxGeometry(8.5, 0.14, 180), roadMat);
    sideRoad.position.set(-34, 0.07, 0);
    sideRoad.receiveShadow = true;
    campusGroup.add(sideRoad);

    for (let z = -80; z <= 80; z += 7) {
      if (Math.abs(z - 25) < 5) continue;
      const dash = new THREE.Mesh(new THREE.BoxGeometry(0.22, 0.16, 3.2), lineMat);
      dash.position.set(-34, 0.085, z);
      campusGroup.add(dash);
    }

    // 3. Side Parking Lot with Parked Cars (East side x = 28)
    const lotMesh = new THREE.Mesh(new THREE.BoxGeometry(16, 0.15, 22), roadMat);
    lotMesh.position.set(29, 0.075, 0);
    lotMesh.receiveShadow = true;
    campusGroup.add(lotMesh);

    for (let i = 0; i < 6; i++) {
      const zLine = -8 + i * 3.2;
      const bayLine = new THREE.Mesh(new THREE.BoxGeometry(4.5, 0.17, 0.15), lineMat);
      bayLine.position.set(25.5, 0.09, zLine);
      campusGroup.add(bayLine);

      const bayLine2 = bayLine.clone();
      bayLine2.position.set(32.5, 0.09, zLine);
      campusGroup.add(bayLine2);
    }

    const parkedPalette = [0xef4444, 0x3b82f6, 0xf59e0b, 0x10b981, 0xe2e8f0, 0x6366f1, 0xec4899];
    for (let i = 0; i < 5; i++) {
      const zPos = -6.4 + i * 3.2;
      const pCar1 = createLowPolyCarMesh(parkedPalette[i % parkedPalette.length]);
      pCar1.position.set(25.5, 0.15, zPos);
      pCar1.rotation.y = Math.PI / 2;
      campusGroup.add(pCar1);

      if (i % 2 === 0) {
        const pCar2 = createLowPolyCarMesh(parkedPalette[(i + 3) % parkedPalette.length]);
        pCar2.position.set(32.5, 0.15, zPos);
        pCar2.rotation.y = -Math.PI / 2;
        campusGroup.add(pCar2);
      }
    }

    // 4. Moving 3D Low-Poly Cars on the Roads
    const trafficSpecs = [
      { axis: "x", dir: 1, z: 26.8, x: -60, speed: 11, color: 0xef4444 },
      { axis: "x", dir: 1, z: 26.8, x: -15, speed: 11, color: 0x3b82f6 },
      { axis: "x", dir: 1, z: 26.8, x: 35, speed: 11, color: 0xfacc15 },
      { axis: "x", dir: -1, z: 23.2, x: 55, speed: 12.5, color: 0x10b981 },
      { axis: "x", dir: -1, z: 23.2, x: 5, speed: 12.5, color: 0xf8fafc },
      { axis: "x", dir: -1, z: 23.2, x: -45, speed: 12.5, color: 0xa855f7 },
      { axis: "z", dir: 1, x: -32.2, z: -50, speed: 9.5, color: 0xf97316 },
      { axis: "z", dir: -1, x: -35.8, z: 45, speed: 10.5, color: 0x06b6d4 },
    ];

    trafficSpecs.forEach((spec) => {
      const carMesh = createLowPolyCarMesh(spec.color);
      if (spec.axis === "x") {
        carMesh.position.set(spec.x, 0.15, spec.z);
        carMesh.rotation.y = spec.dir > 0 ? 0 : Math.PI;
      } else {
        carMesh.position.set(spec.x, 0.15, spec.z);
        carMesh.rotation.y = spec.dir > 0 ? -Math.PI / 2 : Math.PI / 2;
      }
      campusGroup.add(carMesh);
      appState.cars.push({ mesh: carMesh, spec });
    });

    // 5. Front Reflective Blue Pool with Benches
    const poolGroup = new THREE.Group();
    poolGroup.position.set(-11, 0.16, 15.5);

    const poolRim = new THREE.Mesh(
      new THREE.BoxGeometry(10.5, 0.35, 5.2),
      new THREE.MeshLambertMaterial({ color: 0xcbd5e1 })
    );
    poolGroup.add(poolRim);

    const poolWater = new THREE.Mesh(
      new THREE.BoxGeometry(9.7, 0.38, 4.4),
      new THREE.MeshPhongMaterial({
        color: 0x0ea5e9,
        shininess: 120,
        specular: 0xffffff,
        transparent: true,
        opacity: 0.88,
      })
    );
    poolWater.position.y = 0.04;
    poolGroup.add(poolWater);
    campusGroup.add(poolGroup);

    // Benches around the plaza & pool
    const benchPositions = [
      { x: -11, z: 12.0, rot: 0 },
      { x: -11, z: 19.0, rot: Math.PI },
      { x: 10, z: 14.5, rot: 0 },
      { x: 10, z: 17.5, rot: Math.PI },
    ];
    benchPositions.forEach((bp) => {
      const bench = createParkBench();
      bench.position.set(bp.x, 0.16, bp.z);
      bench.rotation.y = bp.rot;
      campusGroup.add(bench);
    });

    // 6. Streetlamps along roads and plaza
    const lampCoords = [
      [-22, 20], [-8, 20], [8, 20], [22, 20],
      [-28, 12], [-28, -4], [-28, -18],
      [20, 12], [20, -6],
    ];
    lampCoords.forEach(([lx, lz]) => {
      const lamp = createStreetLamp();
      lamp.position.set(lx, 0.15, lz);
      campusGroup.add(lamp);
    });

    // 7. Low-Poly 3D Trees around the campus perimeter (strictly outside HQ 1 & Prédio 2 footprints)
    const isInsideAnyBuilding = (tx, tz) => {
      const inHQ1 = tx >= -19.5 && tx <= 19.5 && tz >= -13.5 && tz <= 13.5;
      const inAnnex = tx >= 26.5 && tx <= 65.5 && tz >= -13.5 && tz <= 13.5;
      return inHQ1 || inAnnex;
    };
    const treeCoords = [
      [-24, 14], [-25, 6], [-24, -4], [-25, -13], [-22, -20],
      [-14, -18], [-6, -19], [4, -18], [14, -19], [23, -17],
      [23, 16], [68, 13], [69, 2], [69, -8], [67, -16],
      [-42, 28], [-44, 16], [-43, 4], [-44, -10], [-42, -24],
      [-28, 34], [-16, 35], [-4, 34], [10, 35], [22, 34], [34, 35],
      [-38, 36], [46, 28], [58, 22], [58, -18], [44, -19],
      [-18, -26], [-4, -27], [10, -26], [24, -27], [36, -24],
      [15, 16], [-19, 15],
    ];
    treeCoords.forEach(([tx, tz], idx) => {
      if (isInsideAnyBuilding(tx, tz)) return;
      const scale = 0.85 + (idx % 5) * 0.14;
      const tree = createLowPolyTree(scale, idx % 2 === 0);
      tree.position.set(tx, 0.1, tz);
      campusGroup.add(tree);
    });

    // 8. Distant City Buildings in Soft Fog
    const cityGroup = new THREE.Group();
    const cityMat1 = new THREE.MeshLambertMaterial({ color: 0x64748b });
    const cityMat2 = new THREE.MeshLambertMaterial({ color: 0x475569 });
    const cityMat3 = new THREE.MeshLambertMaterial({ color: 0x94a3b8 });
    const cityMats = [cityMat1, cityMat2, cityMat3];

    for (let i = 0; i < 36; i++) {
      const angle = (i / 36) * Math.PI * 2;
      const dist = 85 + (i % 4) * 18;
      const cx = Math.cos(angle) * dist;
      const cz = Math.sin(angle) * dist - 15;
      if (cz > 35 && Math.abs(cx) < 45) continue; // Keep front camera view clear
      const bw = 8 + (i % 5) * 3;
      const bd = 8 + ((i + 2) % 4) * 3;
      const bh = 16 + (i % 7) * 8;
      const tower = new THREE.Mesh(
        new THREE.BoxGeometry(bw, bh, bd),
        cityMats[i % cityMats.length]
      );
      tower.position.set(cx, bh / 2, cz);
      cityGroup.add(tower);
    }
    campusGroup.add(cityGroup);

    scene.add(campusGroup);
  }

  function createLowPolyCarMesh(bodyColorHex) {
    const car = new THREE.Group();
    const bodyMat = new THREE.MeshLambertMaterial({ color: bodyColorHex });
    const cabinMat = new THREE.MeshLambertMaterial({ color: 0x1e293b });
    const wheelMat = new THREE.MeshLambertMaterial({ color: 0x0f172a });

    const chassis = new THREE.Mesh(new THREE.BoxGeometry(2.4, 0.55, 1.25), bodyMat);
    chassis.position.y = 0.4;
    chassis.castShadow = true;
    car.add(chassis);

    const cabin = new THREE.Mesh(new THREE.BoxGeometry(1.3, 0.48, 1.08), cabinMat);
    cabin.position.set(-0.1, 0.88, 0);
    cabin.castShadow = true;
    car.add(cabin);

    const wheelGeo = new THREE.CylinderGeometry(0.24, 0.24, 0.2, 10);
    wheelGeo.rotateX(Math.PI / 2);
    [
      [-0.7, 0.24, 0.6],
      [0.7, 0.24, 0.6],
      [-0.7, 0.24, -0.6],
      [0.7, 0.24, -0.6],
    ].forEach(([wx, wy, wz]) => {
      const w = new THREE.Mesh(wheelGeo, wheelMat);
      w.position.set(wx, wy, wz);
      car.add(w);
    });

    return car;
  }

  function createLowPolyTree(scale, isRound) {
    const tree = new THREE.Group();
    const trunk = new THREE.Mesh(
      new THREE.CylinderGeometry(0.22, 0.35, 1.8, 7),
      new THREE.MeshLambertMaterial({ color: 0x78350f })
    );
    trunk.position.y = 0.9;
    trunk.castShadow = true;
    tree.add(trunk);

    const foliageMat = new THREE.MeshLambertMaterial({
      color: isRound ? 0x2e7d32 : 0x1b5e20,
    });

    if (isRound) {
      const crown1 = new THREE.Mesh(new THREE.DodecahedronGeometry(1.45, 0), foliageMat);
      crown1.position.y = 2.6;
      crown1.castShadow = true;
      tree.add(crown1);

      const crown2 = new THREE.Mesh(new THREE.DodecahedronGeometry(1.0, 0), foliageMat);
      crown2.position.set(0.5, 3.2, 0.3);
      tree.add(crown2);
    } else {
      const cone1 = new THREE.Mesh(new THREE.ConeGeometry(1.5, 2.5, 7), foliageMat);
      cone1.position.y = 2.4;
      cone1.castShadow = true;
      tree.add(cone1);

      const cone2 = new THREE.Mesh(new THREE.ConeGeometry(1.15, 2.0, 7), foliageMat);
      cone2.position.y = 3.6;
      cone2.castShadow = true;
      tree.add(cone2);
    }

    tree.scale.set(scale, scale, scale);
    return tree;
  }

  function createParkBench() {
    const bench = new THREE.Group();
    const woodMat = new THREE.MeshLambertMaterial({ color: 0xb45309 });
    const legMat = new THREE.MeshLambertMaterial({ color: 0x334155 });

    const seat = new THREE.Mesh(new THREE.BoxGeometry(2.0, 0.1, 0.55), woodMat);
    seat.position.y = 0.42;
    bench.add(seat);

    const back = new THREE.Mesh(new THREE.BoxGeometry(2.0, 0.45, 0.08), woodMat);
    back.position.set(0, 0.68, -0.24);
    bench.add(back);

    [-0.8, 0.8].forEach((lx) => {
      const leg = new THREE.Mesh(new THREE.BoxGeometry(0.1, 0.42, 0.5), legMat);
      leg.position.set(lx, 0.21, 0);
      bench.add(leg);
    });
    return bench;
  }

  function createStreetLamp() {
    const lamp = new THREE.Group();
    const poleMat = new THREE.MeshLambertMaterial({ color: 0x1e293b });
    const bulbMat = new THREE.MeshBasicMaterial({ color: 0xfef08a });

    const pole = new THREE.Mesh(new THREE.CylinderGeometry(0.08, 0.12, 4.2, 8), poleMat);
    pole.position.y = 2.1;
    pole.castShadow = true;
    lamp.add(pole);

    const arm = new THREE.Mesh(new THREE.BoxGeometry(0.8, 0.08, 0.08), poleMat);
    arm.position.set(0.35, 4.15, 0);
    lamp.add(arm);

    const bulb = new THREE.Mesh(new THREE.SphereGeometry(0.2, 8, 8), bulbMat);
    bulb.position.set(0.7, 4.05, 0);
    lamp.add(bulb);

    return lamp;
  }

  // ---------------------------------------------------------------------------
  // 5. 3-STORY CORPORATE HQ BUILDING, FLOORS, STAIRCASE, ROOMS & ROOFTOP
  // ---------------------------------------------------------------------------

  function buildCorporateBuilding() {
    // Initialize department lookup
    DEPARTMENTS_CONFIG.forEach((dept) => {
      appState.departmentsMap[dept.id] = {
        ...dept,
        building: dept.building || "hq1",
        agents: [],
      };
    });

    // Build HQ 1 (x = 0)
    for (let floorIdx = 0; floorIdx < 3; floorIdx++) {
      const floorGroup = buildSingleFloor(floorIdx, "hq1", 0);
      appState.floorGroups[floorIdx] = floorGroup;
      scene.add(floorGroup);
    }

    appState.roofGroup = buildRooftop("AGENTIC HQ", 0);
    scene.add(appState.roofGroup);

    // Build Prédio 2: AGENTIC ANNEX (x = +46)
    for (let floorIdx = 0; floorIdx < 3; floorIdx++) {
      const annexFloor = buildSingleFloor(floorIdx, "annex", ANNEX_OFFSET_X);
      appState.annexFloorGroups[floorIdx] = annexFloor;
      scene.add(annexFloor);
    }

    appState.annexRoofGroup = buildRooftop("AGENTIC ANNEX", ANNEX_OFFSET_X);
    scene.add(appState.annexRoofGroup);

    // Build 3D Glass Skybridge connecting HQ 1 (x=+17) and Prédio 2 (x=+29)
    appState.skybridgeGroup = buildSkybridge();
    scene.add(appState.skybridgeGroup);
  }

  function buildSkybridge() {
    const bridgeGroup = new THREE.Group();
    bridgeGroup.name = "Skybridge_HQ1_Annex";

    const startX = BUILDING_WIDTH / 2; // +17
    const endX = ANNEX_OFFSET_X - BUILDING_WIDTH / 2; // +29
    const span = endX - startX; // 12
    const midX = (startX + endX) / 2; // +23
    const yBridge = FLOOR_HEIGHT + 0.15;

    // Steel floor deck
    const deck = new THREE.Mesh(
      new THREE.BoxGeometry(span + 0.6, 0.25, 3.6),
      new THREE.MeshLambertMaterial({ color: 0x334155 })
    );
    deck.position.set(midX, yBridge, 0);
    deck.castShadow = true;
    deck.receiveShadow = true;
    bridgeGroup.add(deck);

    // Glass tunnel walls + roof
    const glassMat = new THREE.MeshPhongMaterial({
      color: 0x38bdf8,
      transparent: true,
      opacity: 0.28,
      shininess: 140,
    });
    const frontGlass = new THREE.Mesh(new THREE.BoxGeometry(span, 2.5, 0.08), glassMat);
    frontGlass.position.set(midX, yBridge + 1.35, 1.75);
    bridgeGroup.add(frontGlass);

    const backGlass = new THREE.Mesh(new THREE.BoxGeometry(span, 2.5, 0.08), glassMat);
    backGlass.position.set(midX, yBridge + 1.35, -1.75);
    bridgeGroup.add(backGlass);

    const roofGlass = new THREE.Mesh(new THREE.BoxGeometry(span, 0.08, 3.6), glassMat);
    roofGlass.position.set(midX, yBridge + 2.65, 0);
    bridgeGroup.add(roofGlass);

    // CatmullRomCurve3 for animated inter-building message pulses
    const curve = new THREE.CatmullRomCurve3([
      new THREE.Vector3(startX - 4, yBridge + 1.1, 0),
      new THREE.Vector3(startX, yBridge + 1.1, 0),
      new THREE.Vector3(midX, yBridge + 1.25, 0),
      new THREE.Vector3(endX, yBridge + 1.1, 0),
      new THREE.Vector3(endX + 4, yBridge + 1.1, 0),
    ]);
    appState.skybridgeCurve = curve;

    const tubeGeo = new THREE.TubeGeometry(curve, 24, 0.05, 8, false);
    const tubeMat = new THREE.MeshBasicMaterial({
      color: 0x38bdf8,
      transparent: true,
      opacity: 0.45,
    });
    bridgeGroup.add(new THREE.Mesh(tubeGeo, tubeMat));

    // Create 6 reusable message pulse spheres
    for (let i = 0; i < 6; i++) {
      const pulse = new THREE.Mesh(
        new THREE.SphereGeometry(0.22, 12, 12),
        new THREE.MeshBasicMaterial({ color: i % 2 === 0 ? 0x38bdf8 : 0xa855f7 })
      );
      pulse.visible = true;
      bridgeGroup.add(pulse);
      appState.skybridgePulses.push({
        mesh: pulse,
        t: i / 6,
        dir: i % 2 === 0 ? 1 : -1,
        speed: 0.25 + (i % 3) * 0.08,
      });
    }

    return bridgeGroup;
  }

  function buildSingleFloor(floorIdx, buildingId = "hq1", offsetX = 0) {
    const yBase = floorIdx * FLOOR_HEIGHT;
    const floorGroup = new THREE.Group();
    floorGroup.name = `${buildingId}_Floor_${floorIdx}`;
    floorGroup.position.set(offsetX, yBase, 0);

    // 1. Structural Concrete Slab & White Perimeter Rim
    const slabGeo = new THREE.BoxGeometry(BUILDING_WIDTH, 0.28, BUILDING_DEPTH);
    const slabMat = new THREE.MeshLambertMaterial({ color: 0xe2e8f0 });
    const slab = new THREE.Mesh(slabGeo, slabMat);
    slab.position.set(0, 0, 0);
    slab.receiveShadow = true;
    slab.castShadow = true;
    floorGroup.add(slab);

    // Open-plan bright porcelain base floor tile
    const porcelainGeo = new THREE.BoxGeometry(BUILDING_WIDTH - 0.4, 0.06, BUILDING_DEPTH - 0.4);
    const porcelainMat = new THREE.MeshLambertMaterial({ color: 0xf1f5f9 });
    const porcelain = new THREE.Mesh(porcelainGeo, porcelainMat);
    porcelain.position.set(0, 0.16, 0);
    porcelain.receiveShadow = true;
    floorGroup.add(porcelain);

    // Central open-plan corridor carpet runner (along z = 0)
    const corridorCarpet = new THREE.Mesh(
      new THREE.BoxGeometry(27.5, 0.02, 2.4),
      new THREE.MeshLambertMaterial({ color: 0xcbd5e1 })
    );
    corridorCarpet.position.set(1.8, 0.2, 0);
    floorGroup.add(corridorCarpet);

    // 2. Left Staircase Shaft (x from -16.5 to -12.2)
    buildStaircaseShaft(floorGroup);

    // 3. Exterior Glass Curtain Walls & Dark Architectural Mullions for this floor
    buildFloorExteriorCurtain(floorGroup, floorIdx === 0);

    // 4. Department Rooms, Warm Wood Flooring, Internal Glass Partitions, Desks & Agents
    const floorDepts = DEPARTMENTS_CONFIG.filter(
      (d) => d.floorIndex === floorIdx && (d.building || "hq1") === buildingId
    );
    floorDepts.forEach((dept) => {
      buildDepartmentRoom(floorGroup, dept, yBase, offsetX);
    });

    return floorGroup;
  }

  function buildStaircaseShaft(floorGroup) {
    const shaftGroup = new THREE.Group();
    const wallMat = new THREE.MeshLambertMaterial({ color: 0xcbd5e1 });
    const stepMat = new THREE.MeshLambertMaterial({ color: 0x94a3b8 });
    const railMat = new THREE.MeshLambertMaterial({ color: 0x334155 });

    // Shaft back & side partition walls
    const rightWall = new THREE.Mesh(new THREE.BoxGeometry(0.18, FLOOR_HEIGHT - 0.2, 9.5), wallMat);
    rightWall.position.set(-12.2, FLOOR_HEIGHT / 2, -4.8);
    shaftGroup.add(rightWall);

    // Stair flights going up
    const stepsCount = 12;
    for (let s = 0; s < stepsCount; s++) {
      const step = new THREE.Mesh(new THREE.BoxGeometry(1.8, 0.16, 0.55), stepMat);
      step.position.set(-14.3, 0.25 + s * (FLOOR_HEIGHT / stepsCount), -8.2 + s * 0.55);
      step.castShadow = true;
      shaftGroup.add(step);
    }

    // Handrail
    const rail = new THREE.Mesh(new THREE.BoxGeometry(0.08, 0.9, 6.8), railMat);
    rail.position.set(-13.3, FLOOR_HEIGHT / 2 + 0.3, -5.0);
    rail.rotation.x = -0.52;
    shaftGroup.add(rail);

    floorGroup.add(shaftGroup);
  }

  function buildFloorExteriorCurtain(floorGroup, isGroundFloor) {
    const glassMat = new THREE.MeshPhongMaterial({
      color: 0x38bdf8,
      transparent: true,
      opacity: 0.26,
      shininess: 140,
      specular: 0xffffff,
    });
    const mullionMat = new THREE.MeshLambertMaterial({ color: 0x1e293b });

    const h = FLOOR_HEIGHT - 0.25;
    const yCenter = h / 2 + 0.14;

    // Front & Back glass facades
    const frontGlass = new THREE.Mesh(new THREE.BoxGeometry(BUILDING_WIDTH, h, 0.12), glassMat);
    frontGlass.position.set(0, yCenter, BUILDING_DEPTH / 2);
    floorGroup.add(frontGlass);

    const backGlass = new THREE.Mesh(new THREE.BoxGeometry(BUILDING_WIDTH, h, 0.12), glassMat);
    backGlass.position.set(0, yCenter, -BUILDING_DEPTH / 2);
    floorGroup.add(backGlass);

    // Left & Right glass facades
    const leftGlass = new THREE.Mesh(new THREE.BoxGeometry(0.12, h, BUILDING_DEPTH), glassMat);
    leftGlass.position.set(-BUILDING_WIDTH / 2, yCenter, 0);
    floorGroup.add(leftGlass);

    const rightGlass = new THREE.Mesh(new THREE.BoxGeometry(0.12, h, BUILDING_DEPTH), glassMat);
    rightGlass.position.set(BUILDING_WIDTH / 2, yCenter, 0);
    floorGroup.add(rightGlass);

    // Vertical dark architectural window mullions around the perimeter
    for (let x = -BUILDING_WIDTH / 2; x <= BUILDING_WIDTH / 2; x += 3.4) {
      const mFront = new THREE.Mesh(new THREE.BoxGeometry(0.18, h, 0.22), mullionMat);
      mFront.position.set(x, yCenter, BUILDING_DEPTH / 2);
      floorGroup.add(mFront);

      const mBack = mFront.clone();
      mBack.position.set(x, yCenter, -BUILDING_DEPTH / 2);
      floorGroup.add(mBack);
    }

    for (let z = -BUILDING_DEPTH / 2; z <= BUILDING_DEPTH / 2; z += 3.6) {
      const mLeft = new THREE.Mesh(new THREE.BoxGeometry(0.22, h, 0.18), mullionMat);
      mLeft.position.set(-BUILDING_WIDTH / 2, yCenter, z);
      floorGroup.add(mLeft);

      const mRight = mLeft.clone();
      mRight.position.set(BUILDING_WIDTH / 2, yCenter, z);
      floorGroup.add(mRight);
    }

    // Ground floor main entrance canopy
    if (isGroundFloor) {
      const canopy = new THREE.Mesh(
        new THREE.BoxGeometry(7.2, 0.24, 3.2),
        new THREE.MeshLambertMaterial({ color: 0x0f172a })
      );
      canopy.position.set(0, 3.2, BUILDING_DEPTH / 2 + 1.5);
      floorGroup.add(canopy);
    }
  }

  function buildDepartmentRoom(floorGroup, dept, yBase, offsetX = 0) {
    const w = dept.bounds.xMax - dept.bounds.xMin;
    const d = dept.bounds.zMax - dept.bounds.zMin;
    const cx = dept.center.x;
    const cz = dept.center.z;
    const worldCx = offsetX + cx;

    // 1. Warm Wood-Floored Room Surface or Colored Accent Trim
    if (dept.floorStyle === "wood") {
      const woodMat = new THREE.MeshLambertMaterial({ color: 0xc89d66 });
      const woodNorth = new THREE.Mesh(new THREE.BoxGeometry(w - 0.3, 0.04, 7.6), woodMat);
      woodNorth.position.set(cx, 0.2, -5.2);
      woodNorth.receiveShadow = true;
      floorGroup.add(woodNorth);

      const woodSouth = new THREE.Mesh(new THREE.BoxGeometry(w - 0.3, 0.04, 7.6), woodMat);
      woodSouth.position.set(cx, 0.2, 5.2);
      woodSouth.receiveShadow = true;
      floorGroup.add(woodSouth);
    }

    // Department color accent strip along the floor border
    const stripMat = new THREE.MeshBasicMaterial({ color: dept.accentHex });
    const strip = new THREE.Mesh(new THREE.BoxGeometry(w - 0.6, 0.05, 0.18), stripMat);
    strip.position.set(cx, 0.21, -1.3);
    floorGroup.add(strip);

    // 2. Internal Glass Partition Walls dividing departments
    const partGlassMat = new THREE.MeshPhongMaterial({
      color: 0xe2e8f0,
      transparent: true,
      opacity: 0.32,
      shininess: 90,
    });
    const frameMat = new THREE.MeshLambertMaterial({ color: 0x334155 });
    const wallH = 2.6;

    // Right boundary glass divider (north & south of central corridor)
    if (dept.bounds.xMax < 15.5) {
      const pNorth = new THREE.Mesh(new THREE.BoxGeometry(0.1, wallH, 7.6), partGlassMat);
      pNorth.position.set(dept.bounds.xMax, wallH / 2 + 0.2, -5.2);
      floorGroup.add(pNorth);

      const pSouth = new THREE.Mesh(new THREE.BoxGeometry(0.1, wallH, 7.6), partGlassMat);
      pSouth.position.set(dept.bounds.xMax, wallH / 2 + 0.2, 5.2);
      floorGroup.add(pSouth);

      const topFrameN = new THREE.Mesh(new THREE.BoxGeometry(0.14, 0.08, 7.6), frameMat);
      topFrameN.position.set(dept.bounds.xMax, wallH + 0.2, -5.2);
      floorGroup.add(topFrameN);

      const topFrameS = topFrameN.clone();
      topFrameS.position.set(dept.bounds.xMax, wallH + 0.2, 5.2);
      floorGroup.add(topFrameS);
    }

    // 3. Register Projected 3D Room Banner World Anchor
    appState.roomBanners.push({
      deptId: dept.id,
      floorId: dept.floorId,
      floorIndex: dept.floorIndex,
      worldPos: new THREE.Vector3(worldCx, yBase + 3.35, cz - 2.5),
      el: null,
    });

    // 3b. Shared-geometry Interior Room Furniture (plants, server rack, cabinet, lounge bench)
    addDepartmentFurniture(floorGroup, dept);

    // 4. Desks, Monitors, Chairs & 56 Humanoid 3D AI Agents
    const count = dept.agentCount;
    const cols = count > 6 ? 3 : 2;
    const rows = Math.ceil(count / cols);
    const xSpan = w - 2.2;
    const xStep = cols > 1 ? xSpan / (cols - 1) : 0;

    for (let i = 0; i < count; i++) {
      const col = i % cols;
      const row = Math.floor(i / cols);

      const deskX =
        cols === 1
          ? cx
          : dept.bounds.xMin + 1.1 + col * xStep;

      // Place rows on North side (z < -2.2) and South side (z > 2.2) of corridor
      let deskZ;
      if (rows <= 3) {
        const zSlots = [-6.8, -3.6, 4.2, 7.2];
        deskZ = zSlots[row % zSlots.length];
      } else {
        const zSlots = [-7.2, -4.2, 3.8, 7.0];
        deskZ = zSlots[row % zSlots.length];
      }

      const globalIdx = appState.agents.length + 1;
      const agentId = `agent_${String(globalIdx).padStart(2, "0")}`;
      const roleTitle = dept.roles[i % dept.roles.length];
      const projectId =
        dept.projectsList && dept.projectsList[i]
          ? dept.projectsList[i]
          : dept.projectId;

      // All agents initialize in idle ('repouso') until real tasks arrive from backend
      const initialState = "repouso";
      const isCorridorWalker = (i === count - 1 && count >= 5);

      const workstation = createWorkstationMesh(agentId, dept.accentHex);
      workstation.group.position.set(deskX, 0.2, deskZ);
      floorGroup.add(workstation.group);

      const agentObj = createHumanoidAgentMesh(globalIdx, agentId, initialState);
      const basePos = new THREE.Vector3(deskX, 0.2, deskZ + 0.58);
      if (isCorridorWalker && initialState === "repouso") {
        agentObj.group.position.set(deskX, 0.2, 0.0);
      } else {
        agentObj.group.position.copy(basePos);
        agentObj.group.rotation.y = Math.PI; // Facing desk monitor (-Z)
      }
      floorGroup.add(agentObj.group);

      const initialStep = "Estacao em repouso";
      const initialLogs = ["[INIT] Agente em repouso aguardando comandos reais."];

      const agentRecord = {
        id: agentId,
        index: globalIdx,
        name: `${roleTitle.split(" ")[0]} #${String(globalIdx).padStart(2, "0")}`,
        fullTitle: roleTitle,
        deptId: dept.id,
        deptName: dept.name,
        floorId: dept.floorId,
        floorIndex: dept.floorIndex,
        floorLabel: dept.floorLabel,
        projectId: projectId,
        state: initialState,
        defaultState: initialState,
        taskId: null,
        currentStep: initialStep,
        logs: initialLogs,
        planHash: null,
        challengeToken: null,
        customPrompt: null,
        isWalker: isCorridorWalker,
        walkOriginX: cx - w * 0.32,
        walkRangeX: w * 0.64,
        walkSpeed: 0.7 + (globalIdx % 4) * 0.2,
        walkPhase: globalIdx * 1.1,
        deskWorldPos: new THREE.Vector3(offsetX + deskX, yBase + 0.2, deskZ),
        seatLocalPos: basePos,
        floorYBase: yBase,
        meshGroup: agentObj.group,
        leftArm: agentObj.leftArm,
        rightArm: agentObj.rightArm,
        leftLeg: agentObj.leftLeg,
        rightLeg: agentObj.rightLeg,
        headMesh: agentObj.head,
        haloMesh: agentObj.halo,
        screenMesh: workstation.screenMesh,
        badgeEl: null,
      };

      appState.agents.push(agentRecord);
      appState.departmentsMap[dept.id].agents.push(agentRecord);
    }
  }

  let _SHARED_OFFICE_ASSETS = null;
  function getSharedOfficeAssets() {
    if (_SHARED_OFFICE_ASSETS) return _SHARED_OFFICE_ASSETS;
    _SHARED_OFFICE_ASSETS = {
      geom: {
        deskTop: new THREE.BoxGeometry(1.45, 0.08, 0.78),
        deskLeg: new THREE.BoxGeometry(0.06, 0.74, 0.7),
        stand: new THREE.BoxGeometry(0.12, 0.22, 0.12),
        bezel: new THREE.BoxGeometry(0.76, 0.44, 0.05),
        screen: new THREE.PlaneGeometry(0.7, 0.38),
        keyboard: new THREE.BoxGeometry(0.46, 0.025, 0.16),
        seat: new THREE.BoxGeometry(0.48, 0.08, 0.48),
        chairBack: new THREE.BoxGeometry(0.46, 0.52, 0.08),
        chairBase: new THREE.CylinderGeometry(0.05, 0.22, 0.44, 8),
        pot: new THREE.CylinderGeometry(0.22, 0.16, 0.36, 7),
        plantLeaf: new THREE.DodecahedronGeometry(0.32, 0),
        cabinet: new THREE.BoxGeometry(0.95, 1.45, 0.45),
        rack: new THREE.BoxGeometry(0.65, 1.85, 0.65),
        rackLed: new THREE.BoxGeometry(0.42, 0.06, 0.04),
        sofaBase: new THREE.BoxGeometry(1.7, 0.36, 0.62),
        sofaBack: new THREE.BoxGeometry(1.7, 0.46, 0.14),
      },
      mat: {
        deskTop: new THREE.MeshStandardMaterial({ color: 0xf8fafc, roughness: 0.45, metalness: 0.06 }),
        leg: new THREE.MeshStandardMaterial({ color: 0x334155, roughness: 0.5, metalness: 0.35 }),
        bezel: new THREE.MeshStandardMaterial({ color: 0x0f172a, roughness: 0.35, metalness: 0.4 }),
        keyboard: new THREE.MeshStandardMaterial({ color: 0x1e293b, roughness: 0.6, metalness: 0.2 }),
        chair: new THREE.MeshStandardMaterial({ color: 0x1e293b, roughness: 0.75, metalness: 0.1 }),
        pot: new THREE.MeshStandardMaterial({ color: 0x9a3412, roughness: 0.8 }),
        plantLeaf: new THREE.MeshStandardMaterial({ color: 0x16a34a, roughness: 0.7 }),
        cabinet: new THREE.MeshStandardMaterial({ color: 0x475569, roughness: 0.55, metalness: 0.25 }),
        rack: new THREE.MeshStandardMaterial({ color: 0x0f172a, roughness: 0.4, metalness: 0.6 }),
        sofa: new THREE.MeshStandardMaterial({ color: 0x1d4ed8, roughness: 0.85 }),
      },
      screenMats: new Map(),
      accentMats: new Map(),
    };
    return _SHARED_OFFICE_ASSETS;
  }

  function addDepartmentFurniture(floorGroup, dept) {
    const assets = getSharedOfficeAssets();
    const xMin = dept.bounds.xMin;
    const xMax = dept.bounds.xMax;
    const cx = dept.center.x;

    // Potted plant in front-left corner
    const pot = new THREE.Mesh(assets.geom.pot, assets.mat.pot);
    pot.position.set(xMin + 0.55, 0.38, 8.9);
    floorGroup.add(pot);
    const leaves = new THREE.Mesh(assets.geom.plantLeaf, assets.mat.plantLeaf);
    leaves.position.set(xMin + 0.55, 0.78, 8.9);
    floorGroup.add(leaves);

    // Filing cabinet / bookshelf along back-left wall
    const cabinet = new THREE.Mesh(assets.geom.cabinet, assets.mat.cabinet);
    cabinet.position.set(xMin + 0.75, 0.92, -9.2);
    floorGroup.add(cabinet);

    // Tech server / telemetry rack with department-colored LED strip in back-right corner
    const rack = new THREE.Mesh(assets.geom.rack, assets.mat.rack);
    rack.position.set(xMax - 0.6, 1.12, -9.1);
    floorGroup.add(rack);
    if (!assets.accentMats.has(dept.accentHex)) {
      assets.accentMats.set(dept.accentHex, new THREE.MeshBasicMaterial({ color: dept.accentHex }));
    }
    const led = new THREE.Mesh(assets.geom.rackLed, assets.accentMats.get(dept.accentHex));
    led.position.set(xMax - 0.6, 1.75, -8.76);
    floorGroup.add(led);

    // Lounge sofa near corridor entrance
    const sofaBase = new THREE.Mesh(assets.geom.sofaBase, assets.mat.sofa);
    sofaBase.position.set(cx, 0.38, 9.1);
    floorGroup.add(sofaBase);
    const sofaBack = new THREE.Mesh(assets.geom.sofaBack, assets.mat.sofa);
    sofaBack.position.set(cx, 0.72, 9.34);
    floorGroup.add(sofaBack);
  }

  function createWorkstationMesh(agentId, deptHex) {
    const assets = getSharedOfficeAssets();
    const group = new THREE.Group();

    const deskTop = new THREE.Mesh(assets.geom.deskTop, assets.mat.deskTop);
    deskTop.position.y = 0.74;
    deskTop.castShadow = true;
    deskTop.userData = { agentId };
    group.add(deskTop);
    appState.pickables.push(deskTop);

    // Desk legs
    [-0.65, 0.65].forEach((lx) => {
      const leg = new THREE.Mesh(assets.geom.deskLeg, assets.mat.leg);
      leg.position.set(lx, 0.37, 0);
      group.add(leg);
    });

    // Dual / Widescreen Monitor + Keyboard
    const stand = new THREE.Mesh(assets.geom.stand, assets.mat.leg);
    stand.position.set(0, 0.86, -0.18);
    group.add(stand);

    const monitorBezel = new THREE.Mesh(assets.geom.bezel, assets.mat.bezel);
    monitorBezel.position.set(0, 1.08, -0.18);
    monitorBezel.userData = { agentId };
    group.add(monitorBezel);
    appState.pickables.push(monitorBezel);

    const kbd = new THREE.Mesh(assets.geom.keyboard, assets.mat.keyboard);
    kbd.position.set(0, 0.79, 0.08);
    group.add(kbd);

    const screenMat = new THREE.MeshBasicMaterial({ color: deptHex });
    const screenMesh = new THREE.Mesh(assets.geom.screen, screenMat);
    screenMesh.position.set(0, 1.08, -0.15);
    group.add(screenMesh);

    // Office Ergonomic Chair
    const seat = new THREE.Mesh(assets.geom.seat, assets.mat.chair);
    seat.position.set(0, 0.46, 0.56);
    group.add(seat);

    const chairBack = new THREE.Mesh(assets.geom.chairBack, assets.mat.chair);
    chairBack.position.set(0, 0.74, 0.78);
    group.add(chairBack);

    const chairBase = new THREE.Mesh(assets.geom.chairBase, assets.mat.leg);
    chairBase.position.set(0, 0.22, 0.56);
    group.add(chairBase);

    return { group, screenMesh };
  }

  function createHumanoidAgentMesh(idx, agentId, initialState) {
    const group = new THREE.Group();

    const shirtColor = SHIRT_PALETTE[idx % SHIRT_PALETTE.length];
    const skinColor = SKIN_PALETTE[idx % SKIN_PALETTE.length];
    const hairColor = HAIR_PALETTE[idx % HAIR_PALETTE.length];

    const shirtMat = new THREE.MeshLambertMaterial({ color: shirtColor });
    const skinMat = new THREE.MeshLambertMaterial({ color: skinColor });
    const hairMat = new THREE.MeshLambertMaterial({ color: hairColor });
    const pantsMat = new THREE.MeshLambertMaterial({ color: 0x1e293b });

    // Torso
    const torso = new THREE.Mesh(new THREE.BoxGeometry(0.42, 0.52, 0.24), shirtMat);
    torso.position.y = 0.78;
    torso.castShadow = true;
    torso.userData = { agentId };
    group.add(torso);
    appState.pickables.push(torso);

    // Head
    const head = new THREE.Mesh(new THREE.SphereGeometry(0.18, 12, 12), skinMat);
    head.position.y = 1.22;
    head.castShadow = true;
    head.userData = { agentId };
    group.add(head);
    appState.pickables.push(head);

    // Hair cap
    const hair = new THREE.Mesh(new THREE.BoxGeometry(0.36, 0.14, 0.36), hairMat);
    hair.position.set(0, 1.34, -0.02);
    group.add(hair);

    // Left & Right Arms
    const armGeo = new THREE.BoxGeometry(0.12, 0.42, 0.12);
    const leftArm = new THREE.Mesh(armGeo, shirtMat);
    leftArm.position.set(-0.28, 0.78, 0);
    leftArm.userData = { agentId };
    group.add(leftArm);

    const rightArm = new THREE.Mesh(armGeo, shirtMat);
    rightArm.position.set(0.28, 0.78, 0);
    rightArm.userData = { agentId };
    group.add(rightArm);

    // Left & Right Legs
    const legGeo = new THREE.BoxGeometry(0.15, 0.48, 0.15);
    const leftLeg = new THREE.Mesh(legGeo, pantsMat);
    leftLeg.position.set(-0.11, 0.26, 0);
    group.add(leftLeg);

    const rightLeg = new THREE.Mesh(legGeo, pantsMat);
    rightLeg.position.set(0.11, 0.26, 0);
    group.add(rightLeg);

    // Glowing overhead status indicator crystal/orb
    const stColor = STATE_COLORS[initialState] ? STATE_COLORS[initialState].hex : 0x10b981;
    const haloMat = new THREE.MeshBasicMaterial({ color: stColor });
    const halo = new THREE.Mesh(new THREE.OctahedronGeometry(0.14, 0), haloMat);
    halo.position.y = 1.62;
    halo.userData = { agentId };
    group.add(halo);
    appState.pickables.push(halo);

    return { group, leftArm, rightArm, leftLeg, rightLeg, head, halo };
  }

  function buildRooftop(signTitle = "AGENTIC HQ", offsetX = 0) {
    const yRoof = FLOOR_HEIGHT * 3;
    const roofGroup = new THREE.Group();
    roofGroup.name = `Rooftop_${signTitle}`;
    roofGroup.position.set(offsetX, yRoof, 0);

    // Main Roof Slab + Parapet Wall
    const roofSlab = new THREE.Mesh(
      new THREE.BoxGeometry(BUILDING_WIDTH + 0.4, 0.35, BUILDING_DEPTH + 0.4),
      new THREE.MeshLambertMaterial({ color: 0xe2e8f0 })
    );
    roofSlab.receiveShadow = true;
    roofSlab.castShadow = true;
    roofGroup.add(roofSlab);

    // Rooftop Wooden Lounge Terrace (Right half)
    const deck = new THREE.Mesh(
      new THREE.BoxGeometry(14, 0.12, 16),
      new THREE.MeshLambertMaterial({ color: 0xb47b44 })
    );
    deck.position.set(7.5, 0.22, 0);
    deck.receiveShadow = true;
    roofGroup.add(deck);

    // Lounge Umbrellas & Tables on the wooden terrace
    [
      [4.5, -4.2, 0xef4444],
      [10.5, -4.2, 0x3b82f6],
      [4.5, 3.8, 0xf59e0b],
      [10.5, 3.8, 0x10b981],
    ].forEach(([ux, uz, uColor]) => {
      const umb = createRooftopUmbrellaTable(uColor);
      umb.position.set(ux, 0.28, uz);
      roofGroup.add(umb);
    });

    // Rooftop Solar Panels Array (Left half)
    const panelFrameMat = new THREE.MeshLambertMaterial({ color: 0x334155 });
    const panelCellMat = new THREE.MeshPhongMaterial({
      color: 0x1e3a8a,
      shininess: 130,
      specular: 0x93c5fd,
    });

    for (let r = 0; r < 3; r++) {
      for (let c = 0; c < 4; c++) {
        const pGroup = new THREE.Group();
        const plate = new THREE.Mesh(new THREE.BoxGeometry(2.6, 0.08, 1.6), panelCellMat);
        plate.rotation.x = 0.38;
        plate.position.y = 0.55;
        pGroup.add(plate);

        const strut = new THREE.Mesh(new THREE.CylinderGeometry(0.06, 0.06, 0.55, 6), panelFrameMat);
        strut.position.y = 0.28;
        pGroup.add(strut);

        pGroup.position.set(-12.5 + c * 3.4, 0.2, -5.5 + r * 4.5);
        roofGroup.add(pGroup);
      }
    }

    // 3D Rooftop Sign: "AGENTIC HQ"
    const signBacking = new THREE.Mesh(
      new THREE.BoxGeometry(15.5, 2.2, 0.45),
      new THREE.MeshLambertMaterial({ color: 0x0f172a })
    );
    signBacking.position.set(0, 1.35, BUILDING_DEPTH / 2 - 0.3);
    roofGroup.add(signBacking);

    const signTex = createRooftopSignTexture(signTitle);
    const signFront = new THREE.Mesh(
      new THREE.PlaneGeometry(15.1, 1.9),
      new THREE.MeshBasicMaterial({ map: signTex })
    );
    signFront.position.set(0, 1.35, BUILDING_DEPTH / 2 - 0.05);
    roofGroup.add(signFront);

    return roofGroup;
  }

  function createRooftopUmbrellaTable(umbrellaHex) {
    const g = new THREE.Group();
    const poleMat = new THREE.MeshLambertMaterial({ color: 0xe2e8f0 });
    const table = new THREE.Mesh(
      new THREE.CylinderGeometry(0.85, 0.85, 0.08, 12),
      new THREE.MeshLambertMaterial({ color: 0xf8fafc })
    );
    table.position.y = 0.65;
    g.add(table);

    const pole = new THREE.Mesh(new THREE.CylinderGeometry(0.05, 0.05, 2.1, 8), poleMat);
    pole.position.y = 1.05;
    g.add(pole);

    const top = new THREE.Mesh(
      new THREE.ConeGeometry(1.65, 0.65, 10),
      new THREE.MeshLambertMaterial({ color: umbrellaHex })
    );
    top.position.y = 2.15;
    top.castShadow = true;
    g.add(top);

    return g;
  }

  function createRooftopSignTexture(text) {
    const canvas = document.createElement("canvas");
    canvas.width = 1024;
    canvas.height = 160;
    const ctx = canvas.getContext("2d");

    ctx.fillStyle = "#090f1f";
    ctx.fillRect(0, 0, canvas.width, canvas.height);

    ctx.strokeStyle = "#38bdf8";
    ctx.lineWidth = 6;
    ctx.strokeRect(8, 8, canvas.width - 16, canvas.height - 16);

    ctx.font = "900 84px 'Segoe UI', Arial, sans-serif";
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.shadowColor = "#38bdf8";
    ctx.shadowBlur = 18;
    ctx.fillStyle = "#f8fafc";
    ctx.fillText(text, canvas.width / 2, canvas.height / 2 + 4);

    const texture = new THREE.CanvasTexture(canvas);
    texture.needsUpdate = true;
    return texture;
  }

  // ---------------------------------------------------------------------------
  // 6. FLOOR CUTAWAY SYSTEM & CAMERA GLIDE (`Fachada` | `Térreo` | `1º` | `2º`)
  // ---------------------------------------------------------------------------

  function setBuildingView(bldgKey) {
    if (!BUILDING_VIEW_META[bldgKey]) bldgKey = "campus";
    appState.currentBuilding = bldgKey;

    document.querySelectorAll(".bldg-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.building === bldgKey);
    });

    const bMeta = BUILDING_VIEW_META[bldgKey];
    if (appState.currentFloor === "fachada") {
      camCtrl.desiredTarget.set(bMeta.camTarget.x, bMeta.camTarget.y, bMeta.camTarget.z);
      camCtrl.desiredSpherical.radius = bMeta.camSpherical.radius;
      camCtrl.desiredSpherical.phi = bMeta.camSpherical.phi;
      camCtrl.desiredSpherical.theta = bMeta.camSpherical.theta;
    } else {
      const fMeta = FLOOR_META[appState.currentFloor];
      const xOffset = bldgKey === "annex" ? ANNEX_OFFSET_X : bldgKey === "campus" ? ANNEX_OFFSET_X / 2 : 0;
      camCtrl.desiredTarget.set(xOffset, fMeta.yBase + 1.2, 0);
      camCtrl.desiredSpherical.radius = bldgKey === "campus" ? 44 : 27;
    }
  }

  function setFloorView(floorKey, focusDept) {
    if (!FLOOR_META[floorKey]) floorKey = "fachada";
    appState.currentFloor = floorKey;

    // Update top pill buttons
    document.querySelectorAll(".floor-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.floor === floorKey);
    });

    // Toggle bottom CTA "Entrar no prédio"
    const ctaWrap = document.getElementById("facade-cta-wrap");
    if (ctaWrap) {
      ctaWrap.classList.toggle("hidden", floorKey !== "fachada");
    }

    // Dollhouse Cutaway Visibility Logic (HQ 1 + Prédio 2 Annex)
    const meta = FLOOR_META[floorKey];
    if (floorKey === "fachada") {
      [0, 1, 2].forEach((idx) => {
        if (appState.floorGroups[idx]) appState.floorGroups[idx].visible = true;
        if (appState.annexFloorGroups[idx]) appState.annexFloorGroups[idx].visible = true;
      });
      if (appState.roofGroup) appState.roofGroup.visible = true;
      if (appState.annexRoofGroup) appState.annexRoofGroup.visible = true;
      appState.selectedDeptId = null;
    } else {
      const targetIdx = meta.index;
      [0, 1, 2].forEach((idx) => {
        if (appState.floorGroups[idx]) appState.floorGroups[idx].visible = idx <= targetIdx;
        if (appState.annexFloorGroups[idx]) appState.annexFloorGroups[idx].visible = idx <= targetIdx;
      });
      if (appState.roofGroup) appState.roofGroup.visible = false;
      if (appState.annexRoofGroup) appState.annexRoofGroup.visible = false;
    }

    // Smooth camera lerp target
    if (focusDept) {
      const yBase = focusDept.floorIndex * FLOOR_HEIGHT;
      const focusOffsetX = focusDept.building === "annex" ? ANNEX_OFFSET_X : 0;
      camCtrl.desiredTarget.set(focusOffsetX + focusDept.center.x, yBase + 1.2, focusDept.center.z);
      camCtrl.desiredSpherical.radius = 18.5;
      camCtrl.desiredSpherical.phi = 0.72;
      camCtrl.desiredSpherical.theta = 0.25;
      appState.selectedDeptId = focusDept.id;
    } else if (floorKey === "fachada") {
      const bMeta = BUILDING_VIEW_META[appState.currentBuilding] || BUILDING_VIEW_META.campus;
      camCtrl.desiredTarget.set(bMeta.camTarget.x, bMeta.camTarget.y, bMeta.camTarget.z);
      camCtrl.desiredSpherical.radius = bMeta.camSpherical.radius;
      camCtrl.desiredSpherical.phi = bMeta.camSpherical.phi;
      camCtrl.desiredSpherical.theta = bMeta.camSpherical.theta;
    } else {
      const xOffset =
        appState.currentBuilding === "annex"
          ? ANNEX_OFFSET_X
          : appState.currentBuilding === "campus"
            ? ANNEX_OFFSET_X / 2
            : 0;
      camCtrl.desiredTarget.set(xOffset, meta.camTarget.y, meta.camTarget.z);
      camCtrl.desiredSpherical.radius = appState.currentBuilding === "campus" ? 44 : meta.camSpherical.radius;
      camCtrl.desiredSpherical.phi = meta.camSpherical.phi;
      camCtrl.desiredSpherical.theta = meta.camSpherical.theta;
    }

    renderDepartmentsSidebar();
    syncOverlayVisibility();
  }

  // ---------------------------------------------------------------------------
  // 7. 2D PROJECTED HTML OVERLAYS (ROOM BANNERS & FLOATING AGENT BADGES)
  // ---------------------------------------------------------------------------

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function truncateText(str, maxLen) {
    const s = String(str || "").trim();
    if (s.length <= maxLen) return s;
    return s.slice(0, maxLen - 1) + "...";
  }

  function formatAgentBadgeStatus(ag) {
    if (ag.state === "espera") return "Aguardando HITL";
    if (ag.state === "alerta") {
      const label = ag.customPrompt || ag.taskId || ag.projectId;
      return label ? `Alerta: ${truncateText(label, 16)}` : "Alerta";
    }
    if (ag.state === "execucao") {
      const label = ag.customPrompt || ag.taskId || ag.projectId;
      return label ? `Executando: ${truncateText(label, 18)}` : "Executando";
    }
    return "Ocioso";
  }

  function pushAgentLog(ag, text) {
    if (!ag) return;
    if (!Array.isArray(ag.logs)) ag.logs = [];
    const now = new Date().toISOString().slice(11, 19);
    const entry = `[${now}] ${text}`;
    if (ag.logs[ag.logs.length - 1] === entry) return;
    ag.logs.push(entry);
    if (ag.logs.length > 14) ag.logs.shift();
    if (appState.selectedAgentId === ag.id) {
      renderInspectorLogs(ag);
    }
  }

  function focusCameraOnAgent(ag) {
    if (!ag) return;
    const dept = DEPARTMENTS_CONFIG.find((d) => d.id === ag.deptId) || null;
    if (appState.currentFloor !== ag.floorId) {
      setFloorView(ag.floorId, dept);
    } else if (dept) {
      appState.selectedDeptId = dept.id;
      renderDepartmentsSidebar();
    }
    camCtrl.desiredTarget.set(
      ag.deskWorldPos.x,
      ag.floorYBase + 1.05,
      ag.deskWorldPos.z
    );
    camCtrl.desiredSpherical.radius = 8.5;
    camCtrl.desiredSpherical.phi = 0.72;
    camCtrl.desiredSpherical.theta = 0.28;
    appendLog("info", `[CAMERA] Focando agente ${ag.fullTitle} (${ag.name}) em ${ag.floorLabel}.`);
  }

  function initProjectedDOMOverlays() {
    const overlay = document.getElementById("labels-overlay");
    if (!overlay) return;
    overlay.innerHTML = "";

    // Create 9 Room Banner DOM Elements
    appState.roomBanners.forEach((rb) => {
      const dept = appState.departmentsMap[rb.deptId];
      const el = document.createElement("div");
      el.className = "room-banner-3d";
      el.innerHTML = `
        <span class="banner-dot" style="background:${dept.color}"></span>
        <span>${escapeHtml(dept.name)}</span>
        <span class="banner-count">${dept.agentCount}</span>
      `;
      el.addEventListener("click", (e) => {
        e.stopPropagation();
        setFloorView(dept.floorId, dept);
      });
      overlay.appendChild(el);
      rb.el = el;
    });

    // Create 56 Agent Overhead Badge DOM Elements
    appState.agents.forEach((ag) => {
      const el = document.createElement("div");
      el.className = `agent-badge-3d state-${ag.state}`;
      el.innerHTML = `
        <span class="ag-dot ${ag.state}"></span>
        <span class="ag-label">${escapeHtml(ag.name)}</span>
        <span class="ag-status-pill ${ag.state}">${escapeHtml(formatAgentBadgeStatus(ag))}</span>
      `;
      el.addEventListener("click", (e) => {
        e.stopPropagation();
        openAgentInspector(ag.id);
      });
      overlay.appendChild(el);
      ag.badgeEl = el;
    });

    syncOverlayVisibility();
  }

  function isAgentBadgeVisible(ag, activeFloorIdx, isFacade) {
    if (isFacade || ag.floorIndex !== activeFloorIdx) return false;
    return ag.state === "execucao" || ag.state === "espera" || ag.state === "alerta";
  }

  function syncOverlayVisibility() {
    const isFacade = appState.currentFloor === "fachada";
    const overlay = document.getElementById("labels-overlay");
    if (overlay) {
      overlay.style.display = isFacade ? "none" : "block";
    }

    const activeFloorIdx = FLOOR_META[appState.currentFloor]
      ? FLOOR_META[appState.currentFloor].index
      : -1;

    appState.roomBanners.forEach((rb) => {
      if (!rb.el) return;
      rb.el.style.display = !isFacade && rb.floorIndex === activeFloorIdx ? "flex" : "none";
    });

    appState.agents.forEach((ag) => {
      if (!ag.badgeEl) return;
      ag.badgeEl.style.display = isAgentBadgeVisible(ag, activeFloorIdx, isFacade)
        ? "flex"
        : "none";
    });
  }

  const _projVec = new THREE.Vector3();

  function updateProjectedLabels() {
    if (appState.currentFloor === "fachada") return;
    const activeFloorIdx = FLOOR_META[appState.currentFloor].index;
    const halfW = window.innerWidth / 2;
    const halfH = window.innerHeight / 2;

    // Project Room Banners
    appState.roomBanners.forEach((rb) => {
      if (rb.floorIndex !== activeFloorIdx || !rb.el) return;
      _projVec.copy(rb.worldPos).project(camera);
      if (_projVec.z > 1) {
        rb.el.style.opacity = "0";
        return;
      }
      const x = _projVec.x * halfW + halfW;
      const y = -_projVec.y * halfH + halfH;
      rb.el.style.opacity = "1";
      rb.el.style.left = `${x}px`;
      rb.el.style.top = `${y}px`;
    });

    // Project Active Floor Agent Badges (only active/waiting/alert or hovered/selected)
    appState.agents.forEach((ag) => {
      if (!ag.badgeEl || !isAgentBadgeVisible(ag, activeFloorIdx, false)) return;
      ag.meshGroup.getWorldPosition(_projVec);
      _projVec.y += 1.95;
      _projVec.project(camera);

      if (_projVec.z > 1) {
        ag.badgeEl.style.opacity = "0";
        return;
      }
      const x = _projVec.x * halfW + halfW;
      const y = -_projVec.y * halfH + halfH;
      ag.badgeEl.style.opacity = "1";
      ag.badgeEl.style.left = `${x}px`;
      ag.badgeEl.style.top = `${y}px`;
    });
  }

  // ---------------------------------------------------------------------------
  // 8. TOP-LEFT DEPARTMENTS SIDEBAR & SUMMARY METRICS
  // ---------------------------------------------------------------------------

  function renderDepartmentsSidebar() {
    const listEl = document.getElementById("departments-list");
    if (!listEl) return;

    const groups = [
      { floorId: "terreo", title: "Térreo — Operações & Canais" },
      { floorId: "andar_1", title: "1º Andar — Engenharia & Criação" },
      { floorId: "andar_2", title: "2º Andar — Segurança, Finanças & Diretoria" },
    ];

    let html = "";
    groups.forEach((grp) => {
      html += `<div class="dept-floor-group-label">${grp.title}</div>`;
      const depts = DEPARTMENTS_CONFIG.filter((d) => d.floorId === grp.floorId);
      depts.forEach((dept) => {
        const runtimeDept = appState.departmentsMap[dept.id];
        const agList = runtimeDept ? runtimeDept.agents : [];
        const hasHitl = agList.some((a) => a.state === "espera");
        const hasAlert = agList.some((a) => a.state === "alerta");
        const workingCount = agList.filter((a) => a.state === "execucao").length;

        let dotColor = dept.color;
        if (hasHitl) dotColor = "#a855f7";
        else if (hasAlert) dotColor = "#f59e0b";

        const isActive = appState.selectedDeptId === dept.id;
        const bldgTag = (dept.building || "hq1") === "annex" ? "Prédio 2" : "HQ 1";
        html += `
          <div class="dept-item ${isActive ? "active" : ""}" data-dept-id="${dept.id}">
            <div class="dept-left">
              <span class="dept-dot" style="background:${dotColor}"></span>
              <div class="dept-name-wrap">
                <span class="dept-name">${dept.name}</span>
                <span class="dept-floor-tag">${bldgTag} • ${dept.floorLabel} • ${workingCount} ativos</span>
              </div>
            </div>
            <div class="dept-right">
              <span class="dept-count-badge">${dept.agentCount}</span>
            </div>
          </div>
        `;
      });
    });

    listEl.innerHTML = html;

    listEl.querySelectorAll(".dept-item").forEach((item) => {
      item.addEventListener("click", () => {
        const deptId = item.getAttribute("data-dept-id");
        const dept = DEPARTMENTS_CONFIG.find((d) => d.id === deptId);
        if (dept) {
          setFloorView(dept.floorId, dept);
          appendLog("info", `[CAMERA] Focando departamento: ${dept.name} (${dept.floorLabel}).`);
        }
      });
    });

    updateSummaryCounters();
    renderLiveActivityFeed();
    renderLiveMessagesFeed();
  }

  function renderLiveMessagesFeed() {
    const feedEl = document.getElementById("live-messages-feed");
    if (!feedEl) return;

    const msgs = (appState.agentMessages || []).slice(-12).reverse();
    if (msgs.length === 0) {
      feedEl.innerHTML = `<div class="live-empty">Canal direto aguardando troca de mensagens entre agentes.</div>`;
      return;
    }

    let html = "";
    msgs.forEach((m) => {
      const cross = m.cross_building ? "cross-bldg" : "";
      const routeLabel = `${m.from_agent} → ${m.to_agent}`;
      html += `
        <div class="live-msg-item ${cross}">
          <div class="live-msg-meta">
            <span>${escapeHtml(routeLabel)}</span>
            <span class="live-msg-channel">${escapeHtml(m.channel || "#diretoria")}</span>
          </div>
          <div class="live-msg-body">${escapeHtml(truncateText(m.content || "", 120))}</div>
        </div>
      `;
    });
    feedEl.innerHTML = html;
  }

  function renderLiveActivityFeed() {
    const listEl = document.getElementById("live-activity-list");
    const countEl = document.getElementById("live-activity-count");
    if (!listEl) return;

    const priority = { espera: 0, alerta: 1, execucao: 2 };
    const activeAgents = appState.agents
      .filter((a) => a.state !== "repouso")
      .sort((a, b) => (priority[a.state] ?? 9) - (priority[b.state] ?? 9));

    if (countEl) countEl.textContent = String(activeAgents.length);

    const liveSec = document.getElementById("live-activity-section");
    if (liveSec && !appState.userToggledLiveFeed) {
      liveSec.classList.toggle("collapsed", activeAgents.length === 0 && (appState.agentMessages || []).length === 0);
    }

    if (activeAgents.length === 0) {
      listEl.innerHTML = `<div class="live-empty">Nenhum agente em execucao no momento.</div>`;
      return;
    }

    let html = "";
    activeAgents.forEach((ag) => {
      const stateTag =
        ag.state === "espera" ? "HITL" : ag.state === "alerta" ? "ALERTA" : "EXEC";
      const taskLabel = ag.customPrompt
        ? truncateText(ag.customPrompt, 42)
        : ag.taskId || `task_${ag.projectId}`;
      const stepLabel = ag.currentStep || "Processando tarefa ativa";
      html += `
        <div class="live-item state-${ag.state}" data-agent-id="${escapeHtml(ag.id)}" title="Clique para focar camera em ${escapeHtml(ag.fullTitle)}">
          <div class="live-item-top">
            <span class="live-agent-name">${escapeHtml(ag.name)} — ${escapeHtml(ag.projectId)}</span>
            <span class="live-state-tag ${ag.state}">${stateTag}</span>
          </div>
          <div class="live-task-line">${escapeHtml(taskLabel)}</div>
          <div class="live-step-line">${escapeHtml(stepLabel)}</div>
        </div>
      `;
    });

    listEl.innerHTML = html;
    listEl.querySelectorAll(".live-item").forEach((item) => {
      item.addEventListener("click", () => {
        const agentId = item.getAttribute("data-agent-id");
        const ag = appState.agents.find((a) => a.id === agentId);
        if (ag) focusCameraOnAgent(ag);
      });
    });
  }

  function updateSummaryCounters() {
    const total = appState.agents.length;
    const working = appState.agents.filter((a) => a.state === "execucao").length;
    const waiting = appState.agents.filter((a) => a.state === "espera").length;

    const elTotal = document.getElementById("sum-total-agents");
    const elWork = document.getElementById("sum-working-agents");
    const elWait = document.getElementById("sum-waiting-agents");

    if (elTotal) elTotal.textContent = String(total);
    if (elWork) elWork.textContent = String(working);
    if (elWait) elWait.textContent = String(waiting);
  }

  // ---------------------------------------------------------------------------
  // 9. CUSTOM SPHERICAL ORBIT / PAN / ZOOM CAMERA & RAYCASTER PICKING
  // ---------------------------------------------------------------------------

  function initCameraEvents(domElement) {
    domElement.addEventListener("contextmenu", (e) => e.preventDefault());

    domElement.addEventListener("mousedown", (e) => {
      camCtrl.isDragging = true;
      camCtrl.pointerMoved = false;
      camCtrl.prevMouse.x = e.clientX;
      camCtrl.prevMouse.y = e.clientY;
      camCtrl.downMouse.x = e.clientX;
      camCtrl.downMouse.y = e.clientY;

      if (e.button === 2 || e.button === 1 || e.shiftKey) {
        camCtrl.dragMode = "pan";
      } else {
        camCtrl.dragMode = "orbit";
      }
    });

    window.addEventListener("mousemove", (e) => {
      if (!camCtrl.isDragging) {
        handlePointerHover(e);
        return;
      }

      const dx = e.clientX - camCtrl.prevMouse.x;
      const dy = e.clientY - camCtrl.prevMouse.y;
      camCtrl.prevMouse.x = e.clientX;
      camCtrl.prevMouse.y = e.clientY;

      if (
        Math.abs(e.clientX - camCtrl.downMouse.x) > 4 ||
        Math.abs(e.clientY - camCtrl.downMouse.y) > 4
      ) {
        camCtrl.pointerMoved = true;
      }

      if (camCtrl.dragMode === "orbit") {
        camCtrl.desiredSpherical.theta -= dx * 0.0065;
        camCtrl.desiredSpherical.phi = Math.max(
          0.22,
          Math.min(1.42, camCtrl.desiredSpherical.phi - dy * 0.0055)
        );
      } else {
        // Pan camera target in XZ plane relative to camera yaw
        const panSpeed = camCtrl.spherical.radius * 0.0014;
        const sinT = Math.sin(camCtrl.spherical.theta);
        const cosT = Math.cos(camCtrl.spherical.theta);

        camCtrl.desiredTarget.x -= (cosT * dx + sinT * dy) * panSpeed;
        camCtrl.desiredTarget.z -= (-sinT * dx + cosT * dy) * panSpeed;
      }
    });

    window.addEventListener("mouseup", (e) => {
      if (camCtrl.isDragging && !camCtrl.pointerMoved && e.button === 0) {
        handleRaycasterClick(e);
      }
      camCtrl.isDragging = false;
    });

    domElement.addEventListener(
      "wheel",
      (e) => {
        e.preventDefault();
        const zoomDelta = e.deltaY * 0.032;
        camCtrl.desiredSpherical.radius = Math.max(
          8,
          Math.min(95, camCtrl.desiredSpherical.radius + zoomDelta)
        );
      },
      { passive: false }
    );
  }

  function updateCameraTransform() {
    const lerpFactor = 0.1;
    camCtrl.target.lerp(camCtrl.desiredTarget, lerpFactor);
    camCtrl.spherical.radius +=
      (camCtrl.desiredSpherical.radius - camCtrl.spherical.radius) * lerpFactor;
    camCtrl.spherical.phi +=
      (camCtrl.desiredSpherical.phi - camCtrl.spherical.phi) * lerpFactor;
    camCtrl.spherical.theta +=
      (camCtrl.desiredSpherical.theta - camCtrl.spherical.theta) * lerpFactor;

    const r = camCtrl.spherical.radius;
    const phi = camCtrl.spherical.phi;
    const theta = camCtrl.spherical.theta;

    camera.position.x = camCtrl.target.x + r * Math.sin(phi) * Math.sin(theta);
    camera.position.y = camCtrl.target.y + r * Math.cos(phi);
    camera.position.z = camCtrl.target.z + r * Math.sin(phi) * Math.cos(theta);
    camera.lookAt(camCtrl.target);
  }

  function handlePointerHover(e) {
    const tooltip = document.getElementById("hover-tooltip");
    if (!tooltip) return;

    mouseNDC.x = (e.clientX / window.innerWidth) * 2 - 1;
    mouseNDC.y = -(e.clientY / window.innerHeight) * 2 + 1;

    raycaster.setFromCamera(mouseNDC, camera);
    const hits = raycaster.intersectObjects(appState.pickables, false);

    const visibleHit = hits.find((h) => isObjectFloorVisible(h.object));
    let nextHoverId = null;
    if (visibleHit && visibleHit.object.userData.agentId) {
      const ag = appState.agents.find((a) => a.id === visibleHit.object.userData.agentId);
      if (ag) {
        nextHoverId = ag.id;
        tooltip.style.display = "block";
        tooltip.style.left = `${e.clientX + 14}px`;
        tooltip.style.top = `${e.clientY + 14}px`;
        const stInfo = STATE_COLORS[ag.state] || STATE_COLORS.repouso;
        tooltip.innerHTML = `<strong>${ag.fullTitle}</strong> (${ag.name})<br/><span style="color:#94a3b8">${ag.deptName} • ${stInfo.label}</span>`;
      }
    }
    if (!nextHoverId) {
      tooltip.style.display = "none";
    }
    if (nextHoverId !== appState.hoveredAgentId) {
      appState.hoveredAgentId = nextHoverId;
      syncOverlayVisibility();
    }
  }

  function handleRaycasterClick(e) {
    mouseNDC.x = (e.clientX / window.innerWidth) * 2 - 1;
    mouseNDC.y = -(e.clientY / window.innerHeight) * 2 + 1;

    raycaster.setFromCamera(mouseNDC, camera);
    const hits = raycaster.intersectObjects(appState.pickables, false);
    const visibleHit = hits.find((h) => isObjectFloorVisible(h.object));

    if (visibleHit && visibleHit.object.userData.agentId) {
      openAgentInspector(visibleHit.object.userData.agentId);
    }
  }

  function isObjectFloorVisible(obj) {
    let curr = obj;
    while (curr) {
      if (curr.visible === false) return false;
      curr = curr.parent;
    }
    return true;
  }

  // ---------------------------------------------------------------------------
  // 10. 3D AGENT INSPECTOR CARD & COMMAND / HITL APPROVAL MODAL
  // ---------------------------------------------------------------------------

  function renderInspectorLogs(ag) {
    const stream = document.getElementById("insp-log-stream");
    if (!stream) return;
    const lines = ag && Array.isArray(ag.logs) && ag.logs.length > 0
      ? ag.logs
      : ["[--:--:--] Aguardando eventos de execucao."];
    stream.innerHTML = "";
    lines.forEach((line, idx) => {
      const div = document.createElement("div");
      div.className = idx === lines.length - 1 ? "insp-log-line active" : "insp-log-line";
      div.textContent = line;
      stream.appendChild(div);
    });
    stream.scrollTop = stream.scrollHeight;
  }

  function openAgentInspector(agentId) {
    const ag = appState.agents.find((a) => a.id === agentId) || appState.agents[0];
    if (!ag) return;

    appState.selectedAgentId = ag.id;

    // Ensure the agent's floor is visible if we were in Fachada
    if (appState.currentFloor === "fachada") {
      const dept = DEPARTMENTS_CONFIG.find((d) => d.id === ag.deptId);
      setFloorView(ag.floorId, dept);
    } else {
      syncOverlayVisibility();
    }

    const modal = document.getElementById("agent-inspector-modal");
    if (!modal) return;

    const stMeta = STATE_COLORS[ag.state] || STATE_COLORS.repouso;

    document.getElementById("insp-floor-badge").textContent = ag.floorLabel;
    const statusBadge = document.getElementById("insp-status-badge");
    statusBadge.className = `insp-status-badge ${ag.state}`;
    statusBadge.textContent = stMeta.label;

    document.getElementById("insp-agent-name").textContent = `${ag.fullTitle} (${ag.name})`;
    document.getElementById("insp-agent-role").textContent = `${ag.deptName} / Projeto: ${ag.projectId}`;
    document.getElementById("insp-agent-id").textContent = ag.id;
    document.getElementById("insp-dept-name").textContent = ag.deptName;
    document.getElementById("insp-project-id").textContent = ag.projectId;
    document.getElementById("insp-task-id").textContent =
      ag.customPrompt || ag.taskId || (ag.state === "execucao" ? "Monitoramento Autonomo Ativo" : "Aguardando Comando");

    const speechEl = document.getElementById("insp-speech-box");
    if (ag.customPrompt) {
      speechEl.textContent = `Executando diretriz: ${ag.customPrompt}`;
    } else if (ag.state === "espera") {
      speechEl.textContent = `Plano deterministico RFC 8785 calculado para ${ag.projectId}. Aguardando assinatura Ed25519 para liberar Git Worktree.`;
    } else if (ag.state === "execucao") {
      speechEl.textContent = ag.currentStep || `Processando telemetria e operando tarefas do departamento ${ag.deptName} (P1-P10).`;
    } else {
      speechEl.textContent = `Estacao pronta no ${ag.floorLabel}. Envie um comando abaixo para acionar dispositivos, WhatsApp ou codigo.`;
    }

    renderInspectorLogs(ag);

    // Crypto Plan Hash & HITL Approval visibility
    const cryptoBox = document.getElementById("insp-crypto-box");
    const approvalBox = document.getElementById("insp-approval-box");

    if (ag.planHash || ag.state === "espera") {
      cryptoBox.style.display = "flex";
      document.getElementById("insp-plan-hash").textContent =
        ag.planHash || "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
      document.getElementById("insp-challenge-token").textContent =
        ag.challengeToken || "ch_128bit_active_token";
    } else {
      cryptoBox.style.display = "none";
    }

    approvalBox.style.display = ag.state === "espera" ? "flex" : "none";
    document.getElementById("insp-cmd-feedback").style.display = "none";

    modal.style.display = "flex";
  }

  function closeAgentInspector() {
    const modal = document.getElementById("agent-inspector-modal");
    if (modal) modal.style.display = "none";
    if (appState.selectedAgentId !== null) {
      appState.selectedAgentId = null;
      syncOverlayVisibility();
    }
  }

  // ---------------------------------------------------------------------------
  // 11. BACKEND API INTEGRATION (`/api/office/state`, `/command`, `/trigger`, `/approve`)
  // ---------------------------------------------------------------------------

  async function pollOfficeState() {
    try {
      const resp = await fetch("/api/office/state", { cache: "no-store" });
      if (!resp.ok) return;
      const data = await resp.json();
      appState.apiState = data;
      applyBackendState(data);
    } catch (_) {
      // Offline / static preview resilience
    }
  }

  function applyBackendState(data) {
    if (!data) return;

    // 1. Update Top-Right HUD Badges
    if (data.hud) {
      const elSup = document.getElementById("val-supabase");
      const elWaha = document.getElementById("val-waha");
      const elFind = document.getElementById("val-findings");
      const elWork = document.getElementById("val-workers");

      if (elSup) elSup.textContent = data.hud.supabase === "connected" ? "ON" : String(data.hud.supabase).toUpperCase();
      if (elWaha) elWaha.textContent = data.hud.waha === "online" ? "ON" : String(data.hud.waha).toUpperCase();
      if (elFind) elFind.textContent = String(data.hud.findings_count ?? 0);
      if (elWork) elWork.textContent = data.hud.execution_bridge === "active" ? "ATIVO" : String(data.hud.execution_bridge).toUpperCase();
    }

    // 2. Map real Pending Approvals, Tasks & Command History to our 3D Agents
    const ACTIVE_STATES = { execucao: true, espera: true, alerta: true };
    const STATE_PRIORITY = { espera: 0, alerta: 1, execucao: 2 };
    const assignedByAgentId = {};

    function findTargetAgent(item) {
      if (item.agent_id) {
        const direct = appState.agents.find((a) => a.id === item.agent_id);
        if (direct) return direct;
      }
      const deptId = item.department;
      const projId = item.project_id;
      const byDept = deptId
        ? appState.agents.filter((a) => a.deptId === deptId)
        : [];
      const freeDept = byDept.find((a) => !assignedByAgentId[a.id]);
      if (freeDept) return freeDept;

      const byProj = projId
        ? appState.agents.filter((a) => a.projectId === projId)
        : [];
      const freeProj = byProj.find((a) => !assignedByAgentId[a.id]);
      if (freeProj) return freeProj;

      return byDept[0] || byProj[0] || null;
    }

    function assignItem(item, nextState, defaultStep) {
      if (!ACTIVE_STATES[nextState]) return;
      const target = findTargetAgent(item);
      if (!target) return;
      const existing = assignedByAgentId[target.id];
      if (existing && (STATE_PRIORITY[existing.state] ?? 9) <= (STATE_PRIORITY[nextState] ?? 9)) {
        return;
      }
      assignedByAgentId[target.id] = {
        state: nextState,
        taskId: item.task_id || item.id || null,
        planHash: item.plan_hash || null,
        challengeToken: item.challenge_token || null,
        customPrompt: item.prompt || item.title || null,
        currentStep: defaultStep,
      };
    }

    (data.pending_approvals || []).forEach((pa) => {
      assignItem(pa, "espera", "Aguardando assinatura Ed25519 (HITL)");
    });

    (data.tasks || []).forEach((t) => {
      const visState = t.visual_state;
      if (!ACTIVE_STATES[visState]) return;
      const step =
        visState === "espera"
          ? "Aguardando assinatura Ed25519 (HITL)"
          : visState === "alerta"
            ? `Alerta em ${t.project_id || "tarefa"}`
            : `Executando: ${truncateText(t.prompt || t.title || t.id, 40)}`;
      assignItem(t, visState, step);
    });

    (data.command_history || []).forEach((cmd) => {
      const cmdState = cmd.state;
      if (!ACTIVE_STATES[cmdState]) return;
      const step =
        cmdState === "espera"
          ? "Aguardando assinatura Ed25519 (HITL)"
          : cmdState === "alerta"
            ? `Alerta em ${cmd.project_id || "comando"}`
            : `Executando: ${truncateText(cmd.prompt || cmd.task_id || cmd.command_id, 40)}`;
      assignItem(cmd, cmdState, step);
    });

    // Apply live per-agent activity from AgentMessageBus
    const busActivity = data.agents_activity || {};
    Object.values(busActivity).forEach((act) => {
      if (!act || !act.agent_id) return;
      const ag =
        appState.agents.find((a) => a.id === act.agent_id) ||
        appState.agents.find((a) => a.deptId === act.department);
      if (!ag) return;
      if (act.logs && Array.isArray(act.logs) && act.logs.length > 0) {
        ag.logs = act.logs.slice(-16);
      }
      if (ACTIVE_STATES[act.state]) {
        const prev = assignedByAgentId[ag.id] || {};
        assignedByAgentId[ag.id] = {
          state: act.state,
          taskId: act.task_id || prev.taskId || ag.taskId,
          planHash: prev.planHash || ag.planHash,
          challengeToken: prev.challengeToken || ag.challengeToken,
          customPrompt: act.detail || act.step || prev.customPrompt || ag.customPrompt,
          currentStep: act.step || act.detail || prev.currentStep || "Executando",
        };
      }
    });

    appState.agentMessages = Array.isArray(data.agent_messages) ? data.agent_messages : [];
    appState.interBuildingLinks = Array.isArray(data.inter_building_links) ? data.inter_building_links : [];

    const nowMs = Date.now();
    appState.agents.forEach((ag) => {
      const assigned = assignedByAgentId[ag.id];
      let nextState = "repouso";

      if (assigned) {
        nextState = assigned.state;
        ag.taskId = assigned.taskId;
        ag.planHash = assigned.planHash;
        ag.challengeToken = assigned.challengeToken;
        ag.customPrompt = assigned.customPrompt;
        ag.currentStep = assigned.currentStep;
        ag.localSimUntil = 0;
      } else if (ag.localSimUntil && nowMs < ag.localSimUntil) {
        nextState = ag.state !== "repouso" ? ag.state : "espera";
      } else {
        ag.taskId = null;
        ag.planHash = null;
        ag.challengeToken = null;
        ag.customPrompt = null;
        ag.currentStep = "Estacao em repouso";
        ag.localSimUntil = 0;
      }

      if (ag.state !== nextState) {
        pushAgentLog(ag, `[STATE] Transicao para ${nextState.toUpperCase()} (${ag.taskId || ag.projectId}).`);
      }
      setAgentVisualState(ag, nextState);
    });

    renderDepartmentsSidebar();

    // Auto-refresh Agent Inspector Modal if currently open
    const modal = document.getElementById("agent-inspector-modal");
    if (modal && modal.style.display !== "none" && appState.selectedAgentId) {
      const openAg = appState.agents.find((a) => a.id === appState.selectedAgentId);
      if (openAg) {
        const stMeta = STATE_COLORS[openAg.state] || STATE_COLORS.repouso;
        const badge = document.getElementById("insp-status-badge");
        if (badge) {
          badge.className = `insp-status-badge ${openAg.state}`;
          badge.textContent = stMeta.label;
        }
        const speechEl = document.getElementById("insp-speech-box");
        if (speechEl && openAg.currentStep) {
          speechEl.textContent = openAg.customPrompt
            ? `${openAg.currentStep} — ${openAg.customPrompt}`
            : openAg.currentStep;
        }
        const taskEl = document.getElementById("insp-task-id");
        if (taskEl) {
          taskEl.textContent =
            openAg.customPrompt || openAg.taskId || (openAg.state === "execucao" ? "Monitoramento Autonomo Ativo" : "Aguardando Comando");
        }
        const cryptoBox = document.getElementById("insp-crypto-box");
        const approvalBox = document.getElementById("insp-approval-box");
        if (cryptoBox) {
          if (openAg.planHash || openAg.state === "espera") {
            cryptoBox.style.display = "flex";
            const phEl = document.getElementById("insp-plan-hash");
            const ctEl = document.getElementById("insp-challenge-token");
            if (phEl) phEl.textContent = openAg.planHash || "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
            if (ctEl) ctEl.textContent = openAg.challengeToken || "ch_128bit_active_token";
          } else {
            cryptoBox.style.display = "none";
          }
        }
        if (approvalBox) {
          approvalBox.style.display = openAg.state === "espera" ? "flex" : "none";
        }
        renderInspectorLogs(openAg);
      }
    }
  }

  function setAgentVisualState(ag, newState) {
    if (!STATE_COLORS[newState]) newState = "repouso";
    ag.state = newState;

    const colorHex = STATE_COLORS[newState].hex;
    if (ag.haloMesh && ag.haloMesh.material) {
      ag.haloMesh.material.color.setHex(colorHex);
    }
    if (ag.screenMesh && ag.screenMesh.material) {
      ag.screenMesh.material.color.setHex(colorHex);
    }
    if (ag.badgeEl) {
      ag.badgeEl.className = `agent-badge-3d state-${newState}`;
      const dot = ag.badgeEl.querySelector(".ag-dot");
      if (dot) dot.className = `ag-dot ${newState}`;
      const pill = ag.badgeEl.querySelector(".ag-status-pill");
      if (pill) {
        pill.className = `ag-status-pill ${newState}`;
        pill.textContent = formatAgentBadgeStatus(ag);
      }
      const isFacade = appState.currentFloor === "fachada";
      const activeFloorIdx = FLOOR_META[appState.currentFloor]
        ? FLOOR_META[appState.currentFloor].index
        : -1;
      ag.badgeEl.style.display = isAgentBadgeVisible(ag, activeFloorIdx, isFacade)
        ? "flex"
        : "none";
    }
  }

  async function sendAgentCommand() {
    const ag = appState.agents.find((a) => a.id === appState.selectedAgentId) || appState.agents[0];
    const inputEl = document.getElementById("insp-command-input");
    const feedbackEl = document.getElementById("insp-cmd-feedback");
    if (!ag || !inputEl) return;

    const promptText = inputEl.value.trim();
    if (!promptText) return;

    ag.customPrompt = promptText;
    ag.currentStep = `Executando: ${truncateText(promptText, 40)}`;
    pushAgentLog(ag, `[CMD] Nova diretriz atribuida: "${promptText}"`);
    setAgentVisualState(ag, "execucao");
    renderDepartmentsSidebar();

    try {
      const resp = await fetch("/api/office/command", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          agent_id: ag.id,
          department: ag.deptId,
          project_id: ag.projectId,
          prompt: promptText,
        }),
      });

      if (resp.ok) {
        const res = await resp.json();
        ag.taskId = res.task_id || `cmd_${Date.now()}`;
        if (res.plan_hash) ag.planHash = res.plan_hash;
        if (res.challenge_token) ag.challengeToken = res.challenge_token;
        if (res.state) setAgentVisualState(ag, res.state);
        appendLog(
          "success",
          `[COMMAND] Diretriz enviada para ${ag.fullTitle} (${ag.id}): "${promptText}" -> Tarefa ${ag.taskId}`
        );
      } else {
        // Fallback to /api/office/trigger if backend command route is initializing
        await triggerProjectAnomaly(ag.projectId);
      }
    } catch (_) {
      appendLog("info", `[COMMAND] Diretriz atribuída localmente a ${ag.id}: "${promptText}"`);
    }

    inputEl.value = "";
    if (feedbackEl) {
      feedbackEl.style.display = "block";
      feedbackEl.textContent = `Comando enviado para ${ag.fullTitle}. Tarefa em execucao.`;
    }
    openAgentInspector(ag.id);
    await pollOfficeState();
  }

  async function triggerProjectAnomaly(projectId) {
    const targetProject = projectId || "agrosense";
    appendLog("warn", `[TRIGGER] Disparando anomalia de telemetria em '${targetProject}'...`);

    try {
      const resp = await fetch("/api/office/trigger", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          project_id: targetProject,
          sensor_id: "sensor_moisture_04",
        }),
      });
      if (resp.ok) {
        const data = await resp.json();
        appendLog(
          "hitl",
          `[HITL] Tarefa ${data.task_id} criada em '${targetProject}' (Plan Hash: ${String(data.plan_hash).slice(0, 16)}...). Aguardando aprovação Ed25519.`
        );
        await pollOfficeState();

        // Focus floor and open inspector for an agent on that project
        const ag = appState.agents.find((a) => a.projectId === targetProject && a.state === "espera") ||
                   appState.agents.find((a) => a.projectId === targetProject);
        if (ag) {
          ag.taskId = data.task_id;
          ag.planHash = data.plan_hash;
          ag.challengeToken = data.challenge_token;
          ag.currentStep = "Aguardando assinatura Ed25519 (HITL)";
          pushAgentLog(ag, `[HITL] Anomalia detectada em ${targetProject}; plano ${String(data.plan_hash).slice(0, 12)}... aguardando aprovacao.`);
          setAgentVisualState(ag, "espera");
          renderDepartmentsSidebar();
          openAgentInspector(ag.id);
        }
      }
    } catch (err) {
      appendLog("warn", `[TRIGGER] Simulação ativada localmente para ${targetProject}.`);
      const ag = appState.agents.find((a) => a.projectId === targetProject) || appState.agents[0];
      if (ag) {
        ag.localSimUntil = Date.now() + 30000;
        ag.taskId = `sim_${targetProject}_${Date.now()}`;
        ag.currentStep = "Simulação local (HITL)";
        pushAgentLog(ag, `[TRIGGER] Simulação local ativada para ${targetProject}.`);
        setAgentVisualState(ag, "espera");
        renderDepartmentsSidebar();
        openAgentInspector(ag.id);
      }
    }
  }

  async function approveActiveAgentTask() {
    const ag = appState.agents.find((a) => a.id === appState.selectedAgentId);
    let taskId = ag && ag.taskId ? ag.taskId : null;

    if (!taskId && appState.apiState && appState.apiState.pending_approvals && appState.apiState.pending_approvals.length > 0) {
      taskId = appState.apiState.pending_approvals[0].task_id;
    }

    if (!taskId) return;

    appendLog("hitl", `[ED25519] Assinando desafio criptográfico para ${taskId}...`);
    try {
      const resp = await fetch("/api/office/approve", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ task_id: taskId, decision: "approved" }),
      });
      if (resp.ok) {
        const res = await resp.json();
        appendLog(
          "success",
          `[APPROVED] Assinatura Ed25519 verificada (${res.signature || "OK"}). AgyRunner executando worktree isolado!`
        );
        if (ag) {
          ag.currentStep = "Executando plano aprovado no Git Worktree";
          pushAgentLog(ag, `[APPROVED] Assinatura Ed25519 verificada. Executando ${taskId} em worktree.`);
          setAgentVisualState(ag, "execucao");
          renderDepartmentsSidebar();
          openAgentInspector(ag.id);
        }
        await pollOfficeState();
      }
    } catch (_) {
      if (ag) {
        setAgentVisualState(ag, "execucao");
        openAgentInspector(ag.id);
      }
    }
  }

  // ---------------------------------------------------------------------------
  // 12. REAL-TIME 3D ANIMATION LOOP (CARS, AGENTS TYPING/WALKING, HALOS)
  // ---------------------------------------------------------------------------

  function animateLoop() {
    requestAnimationFrame(animateLoop);

    const dt = Math.min(clock.getDelta(), 0.1);
    const elapsed = clock.getElapsedTime();

    // 1. Update Smooth Spherical Camera
    updateCameraTransform();

    // 2. Animate Moving 3D Low-Poly Traffic Cars on Campus Roads
    appState.cars.forEach((c) => {
      const { mesh, spec } = c;
      if (spec.axis === "x") {
        mesh.position.x += spec.dir * spec.speed * dt;
        if (spec.dir > 0 && mesh.position.x > 95) mesh.position.x = -95;
        if (spec.dir < 0 && mesh.position.x < -95) mesh.position.x = 95;
      } else {
        mesh.position.z += spec.dir * spec.speed * dt;
        if (spec.dir > 0 && mesh.position.z > 80) mesh.position.z = -80;
        if (spec.dir < 0 && mesh.position.z < -80) mesh.position.z = 80;
      }
    });

    // 3. Animate 56 Humanoid 3D AI Agents (Typing at desks, Walking in corridors, Halos)
    appState.agents.forEach((ag) => {
      // Rotate & bob overhead status crystal
      if (ag.haloMesh) {
        ag.haloMesh.rotation.y = elapsed * 2.2 + ag.index;
        ag.haloMesh.position.y = 1.62 + Math.sin(elapsed * 3.5 + ag.index) * 0.06;
      }

      if (ag.state === "repouso" && ag.isWalker) {
        // Gentle stroll in common/corridor area ONLY while idle ('repouso')
        const speedFactor = ag.walkSpeed * 0.65;
        const wave = Math.sin(elapsed * speedFactor + ag.walkPhase);
        const dir = Math.cos(elapsed * speedFactor + ag.walkPhase) >= 0 ? 1 : -1;
        ag.meshGroup.position.x = ag.walkOriginX + (wave * 0.5 + 0.5) * ag.walkRangeX;
        ag.meshGroup.position.z = 0.0;
        ag.meshGroup.rotation.y = dir > 0 ? Math.PI / 2 : -Math.PI / 2;

        // Calm walking arm & leg swing
        const swing = Math.sin(elapsed * 5.5 + ag.index) * 0.38;
        ag.leftLeg.rotation.x = swing;
        ag.rightLeg.rotation.x = -swing;
        ag.leftArm.rotation.x = -swing * 0.6;
        ag.rightArm.rotation.x = swing * 0.6;
      } else {
        // Working agents ('execucao', 'alerta', 'espera') and seated idle agents stay at their desk facing monitor
        if (ag.seatLocalPos) {
          if (ag.meshGroup.position.distanceToSquared(ag.seatLocalPos) > 0.0004) {
            ag.meshGroup.position.lerp(ag.seatLocalPos, Math.min(1, dt * 12));
          } else {
            ag.meshGroup.position.copy(ag.seatLocalPos);
          }
        }
        ag.meshGroup.rotation.y = Math.PI; // Facing desk monitor (-Z)
        ag.leftLeg.rotation.x = 0;
        ag.rightLeg.rotation.x = 0;

        if (ag.state === "espera") {
          // Seated HITL attention posture at desk (raised hand / waiting)
          ag.leftArm.rotation.x = -0.55 + Math.sin(elapsed * 2.5 + ag.index) * 0.08;
          ag.rightArm.rotation.x = -2.1 + Math.sin(elapsed * 5 + ag.index) * 0.22;
          ag.headMesh.rotation.y = Math.sin(elapsed * 2.4 + ag.index) * 0.22;
        } else if (ag.state === "alerta") {
          // Seated alert posture at desk (scanning monitor)
          ag.leftArm.rotation.x = -0.9 + Math.sin(elapsed * 6 + ag.index) * 0.1;
          ag.rightArm.rotation.x = -0.9 + Math.cos(elapsed * 6 + ag.index) * 0.1;
          ag.headMesh.rotation.y = Math.sin(elapsed * 4.5 + ag.index) * 0.28;
        } else if (ag.state === "execucao") {
          // Rapid keyboard typing animation seated at desk
          ag.leftArm.rotation.x = -0.85 + Math.sin(elapsed * 14 + ag.index) * 0.18;
          ag.rightArm.rotation.x = -0.85 + Math.cos(elapsed * 14 + ag.index) * 0.18;
          ag.headMesh.rotation.y = Math.sin(elapsed * 1.8 + ag.index) * 0.12;
        } else {
          // Gentle breathing idle posture at desk
          ag.leftArm.rotation.x = -0.35 + Math.sin(elapsed * 2 + ag.index) * 0.04;
          ag.rightArm.rotation.x = -0.35 + Math.cos(elapsed * 2 + ag.index) * 0.04;
          ag.headMesh.rotation.y = Math.sin(elapsed * 0.9 + ag.index) * 0.08;
        }
      }
    });

    // 3b. Animate Skybridge Inter-Building Message Pulses (CatmullRomCurve3)
    if (appState.skybridgeCurve && appState.skybridgePulses.length > 0) {
      const hasTraffic =
        (appState.interBuildingLinks && appState.interBuildingLinks.length > 0) ||
        appState.agents.some((a) => a.state === "execucao");
      const speedMult = hasTraffic ? 1.8 : 0.45;
      appState.skybridgePulses.forEach((p) => {
        p.t = (p.t + dt * p.speed * speedMult * p.dir + 1) % 1;
        const pos = appState.skybridgeCurve.getPointAt(p.t);
        p.mesh.position.copy(pos);
        p.mesh.scale.setScalar(hasTraffic ? 1.2 : 0.65);
      });
    }

    // 4. Render 3D Scene & Project 2D Floating Labels
    renderer.render(scene, camera);
    updateProjectedLabels();
  }

  function onWindowResize() {
    if (!camera || !renderer) return;
    camera.aspect = window.innerWidth / window.innerHeight;
    camera.updateProjectionMatrix();
    renderer.setSize(window.innerWidth, window.innerHeight);
  }

  // ---------------------------------------------------------------------------
  // 13. UI EVENT BINDINGS & TELEMETRY LOGGING
  // ---------------------------------------------------------------------------

  function appendLog(level, message) {
    const stream = document.getElementById("console-stream");
    if (!stream) return;
    const now = new Date().toISOString().slice(11, 19);
    const line = document.createElement("div");
    line.className = `log-entry ${level || "info"}`;
    line.textContent = `[${now}] ${message}`;
    stream.appendChild(line);
    stream.scrollTop = stream.scrollHeight;
  }

  function bindUIEvents() {
    // Top center building selector buttons (Campus Completo | HQ 1 | Annex)
    document.querySelectorAll(".bldg-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const bldgKey = btn.dataset.building;
        setBuildingView(bldgKey);
      });
    });

    // Top center floor cutaway pill buttons
    document.querySelectorAll(".floor-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const floorKey = btn.dataset.floor;
        setFloorView(floorKey, null);
      });
    });

    // Bottom floating CTA: "Entrar no prédio"
    const btnEnter = document.getElementById("btn-enter-building");
    if (btnEnter) {
      btnEnter.addEventListener("click", () => {
        setFloorView("terreo", null);
        appendLog("info", "[VIEW] Entrando no prédio — Modo Dollhouse Cutaway (Térreo).");
      });
    }

    // Collapse / Expand Departments panel
    const btnCollapseDepts = document.getElementById("btn-collapse-depts");
    if (btnCollapseDepts) {
      btnCollapseDepts.addEventListener("click", () => {
        const panel = document.getElementById("departments-panel");
        if (panel) panel.classList.toggle("minimized");
      });
    }

    // Collapse / Expand Live Activity section
    const liveToggleHeader = document.getElementById("live-activity-toggle");
    if (liveToggleHeader) {
      liveToggleHeader.addEventListener("click", () => {
        const sec = document.getElementById("live-activity-section");
        if (sec) {
          appState.userToggledLiveFeed = true;
          sec.classList.toggle("collapsed");
        }
      });
    }

    // Top-right HUD quick buttons
    const btnAnomaly = document.getElementById("btn-trigger-anomaly");
    if (btnAnomaly) {
      btnAnomaly.addEventListener("click", () => triggerProjectAnomaly("agrosense"));
    }

    const btnGlobalCmd = document.getElementById("btn-open-global-cmd");
    if (btnGlobalCmd) {
      btnGlobalCmd.addEventListener("click", () => {
        // Open Alfred (Chief Orchestrator) or first agent
        const alfred =
          appState.agents.find((a) => a.deptId === "diretoria_alfred") || appState.agents[0];
        if (alfred) openAgentInspector(alfred.id);
      });
    }

    const btnResetCam = document.getElementById("btn-reset-camera");
    if (btnResetCam) {
      btnResetCam.addEventListener("click", () => setFloorView(appState.currentFloor, null));
    }

    const btnToggleLogs = document.getElementById("btn-toggle-logs");
    const telemetryDrawer = document.getElementById("telemetry-drawer");
    const telemetryHeaderBar = document.getElementById("telemetry-header-bar");
    const syncLogsToggleState = () => {
      if (btnToggleLogs && telemetryDrawer) {
        btnToggleLogs.classList.toggle("active", !telemetryDrawer.classList.contains("collapsed"));
      }
    };
    if (btnToggleLogs && telemetryDrawer) {
      btnToggleLogs.addEventListener("click", () => {
        telemetryDrawer.classList.toggle("collapsed");
        syncLogsToggleState();
      });
    }
    if (telemetryHeaderBar && telemetryDrawer) {
      telemetryHeaderBar.addEventListener("click", () => {
        telemetryDrawer.classList.toggle("collapsed");
        syncLogsToggleState();
      });
    }

    const btnClearLogs = document.getElementById("btn-clear-logs");
    if (btnClearLogs) {
      btnClearLogs.addEventListener("click", (e) => {
        e.stopPropagation();
        const stream = document.getElementById("console-stream");
        if (stream) stream.innerHTML = "";
      });
    }

    // Inspector Modal Controls
    document.getElementById("insp-close-btn")?.addEventListener("click", closeAgentInspector);
    document.getElementById("insp-btn-close-footer")?.addEventListener("click", closeAgentInspector);

    document.getElementById("insp-btn-send-cmd")?.addEventListener("click", sendAgentCommand);
    document.getElementById("insp-command-input")?.addEventListener("keydown", (e) => {
      if (e.key === "Enter") sendAgentCommand();
    });

    document.querySelectorAll(".preset-chip").forEach((chip) => {
      chip.addEventListener("click", () => {
        const inputEl = document.getElementById("insp-command-input");
        if (inputEl) {
          inputEl.value = chip.getAttribute("data-prompt") || "";
          inputEl.focus();
        }
      });
    });

    document.getElementById("insp-btn-approve")?.addEventListener("click", approveActiveAgentTask);

    document.getElementById("insp-btn-trigger-station")?.addEventListener("click", () => {
      const ag = appState.agents.find((a) => a.id === appState.selectedAgentId);
      triggerProjectAnomaly(ag ? ag.projectId : "agrosense");
    });

    document.getElementById("insp-btn-focus-cam")?.addEventListener("click", () => {
      const ag = appState.agents.find((a) => a.id === appState.selectedAgentId);
      if (ag) {
        const dept = DEPARTMENTS_CONFIG.find((d) => d.id === ag.deptId);
        setFloorView(ag.floorId, dept);
        closeAgentInspector();
      }
    });

    window.addEventListener("keydown", (e) => {
      if (e.key === "Escape") closeAgentInspector();
    });
  }

  // ---------------------------------------------------------------------------
  // 14. BOOTSTRAP
  // ---------------------------------------------------------------------------

  window.addEventListener("DOMContentLoaded", () => {
    initThreeEngine();
    initProjectedDOMOverlays();
    renderDepartmentsSidebar();
    bindUIEvents();
    setFloorView("fachada", null);
    animateLoop();

    // Poll backend state immediately and every 1500ms
    pollOfficeState();
    setInterval(pollOfficeState, 1500);
  });
})();
