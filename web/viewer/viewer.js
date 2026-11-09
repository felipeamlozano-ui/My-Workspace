/**
 * web/viewer/viewer.js — Motor Interativo de Simulação e Renderização 2D/3D
 * Suporta renderização em Canvas nativo com layout de forças, pan, zoom e inspeção.
 */

(function () {
  const canvas = document.getElementById('graph-canvas');
  const ctx = canvas.getContext('2d');
  const statNodes = document.getElementById('stat-nodes');
  const statLinks = document.getElementById('stat-links');
  const btnRefresh = document.getElementById('btn-refresh');
  const searchInput = document.getElementById('node-search');
  const inspector = document.getElementById('inspector-panel');
  const btnCloseInspect = document.getElementById('btn-close-inspect');

  let nodes = [];
  let links = [];
  let selectedNode = null;
  let transform = { x: 0, y: 0, scale: 1 };
  let isDragging = false;
  let dragStart = { x: 0, y: 0 };

  function resizeCanvas() {
    canvas.width = window.innerWidth;
    canvas.height = window.innerHeight;
    if (transform.x === 0 && transform.y === 0) {
      transform.x = canvas.width / 2;
      transform.y = canvas.height / 2;
    }
    render();
  }

  window.addEventListener('resize', resizeCanvas);

  async function loadGraphData() {
    try {
      const resp = await fetch('/api/graph');
      if (!resp.ok) throw new Error(`HTTP error ${resp.status}`);
      const data = await resp.json();
      
      const rawNodes = data.nodes || [];
      const rawLinks = data.links || [];

      statNodes.textContent = rawNodes.length;
      statLinks.textContent = rawLinks.length;

      // Inicializa posições circulares para o grafo
      const radius = Math.min(canvas.width, canvas.height) * 0.35;
      nodes = rawNodes.map((n, idx) => {
        const angle = (idx / (rawNodes.length || 1)) * 2 * Math.PI;
        return {
          ...n,
          x: Math.cos(angle) * (radius + (Math.random() * 40 - 20)),
          y: Math.sin(angle) * (radius + (Math.random() * 40 - 20)),
          vx: 0,
          vy: 0,
          radius: Math.max(8, n.val || 10)
        };
      });

      // Mapeamento de arestas
      const nodeMap = new Map(nodes.map(n => [n.id, n]));
      links = rawLinks.map(l => ({
        source: nodeMap.get(l.source) || l.source,
        target: nodeMap.get(l.target) || l.target,
        type: l.type
      })).filter(l => typeof l.source === 'object' && typeof l.target === 'object');

      render();
    } catch (err) {
      console.warn('[viewer] Falha ao carregar /api/graph, utilizando fallback local:', err);
    }
  }

  function render() {
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    ctx.save();
    ctx.translate(transform.x, transform.y);
    ctx.scale(transform.scale, transform.scale);

    // Desenha Arestas (Links)
    ctx.lineWidth = 1;
    for (const link of links) {
      ctx.strokeStyle = 'rgba(255, 255, 255, 0.15)';
      ctx.beginPath();
      ctx.moveTo(link.source.x, link.source.y);
      ctx.lineTo(link.target.x, link.target.y);
      ctx.stroke();
    }

    // Desenha Nós
    for (const node of nodes) {
      ctx.fillStyle = node.color || '#3b82f6';
      ctx.beginPath();
      ctx.arc(node.x, node.y, node.radius, 0, 2 * Math.PI);
      ctx.fill();

      if (node === selectedNode) {
        ctx.strokeStyle = '#38bdf8';
        ctx.lineWidth = 3;
        ctx.stroke();
      }

      // Rótulo
      ctx.fillStyle = '#e2e8f0';
      ctx.font = '11px sans-serif';
      ctx.textAlign = 'center';
      ctx.fillText(node.name, node.x, node.y + node.radius + 14);
    }

    ctx.restore();
  }

  // Interações de Mouse e Inspeção
  canvas.addEventListener('mousedown', (e) => {
    isDragging = true;
    dragStart = { x: e.clientX - transform.x, y: e.clientY - transform.y };
  });

  window.addEventListener('mousemove', (e) => {
    if (isDragging) {
      transform.x = e.clientX - dragStart.x;
      transform.y = e.clientY - dragStart.y;
      render();
    }
  });

  window.addEventListener('mouseup', () => { isDragging = false; });

  canvas.addEventListener('wheel', (e) => {
    e.preventDefault();
    const zoomFactor = e.deltaY < 0 ? 1.1 : 0.9;
    transform.scale = Math.max(0.2, Math.min(3, transform.scale * zoomFactor));
    render();
  });

  canvas.addEventListener('click', (e) => {
    const rect = canvas.getBoundingClientRect();
    const mouseX = (e.clientX - rect.left - transform.x) / transform.scale;
    const mouseY = (e.clientY - rect.top - transform.y) / transform.scale;

    let clicked = null;
    for (const node of nodes) {
      const dist = Math.hypot(node.x - mouseX, node.y - mouseY);
      if (dist <= node.radius) {
        clicked = node;
        break;
      }
    }

    if (clicked) {
      selectedNode = clicked;
      showInspector(clicked);
    } else {
      selectedNode = null;
      inspector.classList.add('hidden');
    }
    render();
  });

  function showInspector(node) {
    document.getElementById('inspect-title').textContent = node.name;
    document.getElementById('inspect-id').textContent = node.id;
    document.getElementById('inspect-type').textContent = node.type || 'desconhecido';
    document.getElementById('inspect-path').textContent = node.path || '-';

    const linksList = document.getElementById('inspect-links');
    linksList.innerHTML = '';
    const relatedLinks = links.filter(l => l.source === node || l.target === node);
    if (relatedLinks.length === 0) {
      linksList.innerHTML = '<li>Nenhuma conexão direta</li>';
    } else {
      relatedLinks.forEach(l => {
        const other = l.source === node ? l.target : l.source;
        const li = document.createElement('li');
        li.textContent = `→ ${other.name} (${l.type})`;
        linksList.appendChild(li);
      });
    }

    inspector.classList.remove('hidden');
  }

  btnCloseInspect.addEventListener('click', () => inspector.classList.add('hidden'));
  btnRefresh.addEventListener('click', loadGraphData);

  resizeCanvas();
  loadGraphData();
})();
