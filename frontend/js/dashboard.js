/**
 * IDORadar Dashboard Logic
 * Manages page navigation, data loading, and UI interactions.
 */

// ── State ──────────────────────────────────────────
var state = {
    currentPage: 'overview',
    selectedProject: null,
    projects: [],
    traffic: [],
    campaigns: [],
    vulns: [],
    authConfigs: []
};

// ── Auth guard ─────────────────────────────────────
if (!localStorage.getItem('idoradar_token')) {
    window.location.href = '/static/login.html';
}

// ── Toast ──────────────────────────────────────────
function toast(message, type) {
    var el = document.createElement('div');
    el.className = 'toast toast-' + (type || 'success');
    el.textContent = message;
    document.body.appendChild(el);
    setTimeout(function() { el.remove(); }, 3000);
}

// ── Sidebar toggle (mobile) ───────────────────────
function toggleSidebar() {
    var sidebar = document.getElementById('sidebar');
    var overlay = document.getElementById('sidebar-overlay');
    sidebar.classList.toggle('-translate-x-full');
    overlay.classList.toggle('hidden');
}

document.getElementById('sidebar-toggle').addEventListener('click', toggleSidebar);

// ── Page navigation ────────────────────────────────
function showPage(pageName) {
    state.currentPage = pageName;

    // Hide all pages
    document.querySelectorAll('.page-content').forEach(function(el) {
        el.classList.add('hidden');
    });
    // Show target
    var target = document.getElementById('page-' + pageName);
    if (target) target.classList.remove('hidden');

    // Update nav active state
    document.querySelectorAll('.nav-link[data-page]').forEach(function(el) {
        el.classList.toggle('active', el.dataset.page === pageName);
    });

    // Update title
    var titles = {
        overview: 'Overview',
        projects: 'Projects',
        traffic: 'Captured Traffic',
        scans: 'Test Campaigns',
        vulnerabilities: 'Vulnerabilities',
        'auth-configs': 'Auth Configurations'
    };
    document.getElementById('page-title').textContent = titles[pageName] || pageName;

    // Close sidebar on mobile
    var sidebar = document.getElementById('sidebar');
    if (!sidebar.classList.contains('-translate-x-full') && window.innerWidth < 1024) {
        toggleSidebar();
    }

    // Load data for page
    loadPageData(pageName);
}

// Nav link clicks
document.querySelectorAll('.nav-link[data-page]').forEach(function(el) {
    el.addEventListener('click', function(e) {
        e.preventDefault();
        showPage(this.dataset.page);
    });
});

// ── Data loading ───────────────────────────────────
async function loadPageData(page) {
    var pid = state.selectedProject;
    try {
        switch (page) {
            case 'overview':
                await loadOverview();
                break;
            case 'projects':
                await loadProjects();
                break;
            case 'traffic':
                if (pid) await loadTraffic(pid);
                break;
            case 'scans':
                if (pid) await loadCampaigns(pid);
                break;
            case 'vulnerabilities':
                if (pid) await loadVulnerabilities(pid);
                break;
            case 'auth-configs':
                if (pid) await loadAuthConfigs(pid);
                break;
        }
    } catch (err) {
        console.error('Failed to load', page, err);
    }
}

// ── Overview ─────────────────────────────────────
async function loadOverview() {
    var projects = await api.getProjects();
    state.projects = Array.isArray(projects) ? projects : [];
    document.getElementById('stat-projects').textContent = state.projects.length;

    if (state.selectedProject) {
        document.getElementById('no-project-notice').classList.add('hidden');
        try {
            var traffic = await api.getTraffic(state.selectedProject);
            var trafficArr = Array.isArray(traffic) ? traffic : [];
            document.getElementById('stat-traffic').textContent = trafficArr.length;
        } catch(e) { document.getElementById('stat-traffic').textContent = '0'; }

        try {
            var campaigns = await api.getCampaigns(state.selectedProject);
            var camArr = Array.isArray(campaigns) ? campaigns : [];
            document.getElementById('stat-campaigns').textContent = camArr.length;
        } catch(e) { document.getElementById('stat-campaigns').textContent = '0'; }

        try {
            var summary = await api.getVulnSummary(state.selectedProject);
            document.getElementById('stat-vulns').textContent = summary.total || 0;
            updateSeverityBars(summary);
        } catch(e) {
            document.getElementById('stat-vulns').textContent = '0';
        }
    } else {
        document.getElementById('no-project-notice').classList.remove('hidden');
        document.getElementById('stat-traffic').textContent = '0';
        document.getElementById('stat-campaigns').textContent = '0';
        document.getElementById('stat-vulns').textContent = '0';
    }
}

function updateSeverityBars(summary) {
    var total = Math.max(summary.total || 1, 1);
    var levels = ['critical', 'high', 'medium', 'low', 'info'];
    levels.forEach(function(level) {
        var count = summary[level] || 0;
        var pct = Math.round((count / total) * 100);
        document.getElementById('bar-' + level).style.width = pct + '%';
        document.getElementById('count-' + level).textContent = count;
    });
}

// ── Projects ─────────────────────────────────────
async function loadProjects() {
    var projects = await api.getProjects();
    state.projects = Array.isArray(projects) ? projects : [];
    populateProjectSelector();
    renderProjects();
}

function renderProjects() {
    var grid = document.getElementById('projects-grid');
    var noProjects = document.getElementById('no-projects');

    if (state.projects.length === 0) {
        grid.innerHTML = '';
        noProjects.classList.remove('hidden');
        return;
    }
    noProjects.classList.add('hidden');

    grid.innerHTML = state.projects.map(function(p) {
        var dateStr = new Date(p.created_at).toLocaleDateString();
        return '<div class="project-card" onclick="selectProject(' + p.id + ')">' +
            '<div class="flex items-center justify-between mb-3">' +
                '<h3 class="font-semibold truncate">' + escapeHtml(p.name) + '</h3>' +
                '<button onclick="event.stopPropagation(); deleteProject(' + p.id + ')" class="text-gray-500 hover:text-red-400 text-sm" title="Delete">' +
                    '<svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M19 7l-.867 12.142A2 2 0 0116.138 21H7.862a2 2 0 01-1.995-1.858L5 7m5 4v6m4-6v6m1-10V4a1 1 0 00-1-1h-4a1 1 0 00-1 1v3M4 7h16"/></svg>' +
                '</button>' +
            '</div>' +
            '<p class="text-xs text-gray-500 font-mono truncate mb-2">' + escapeHtml(p.base_url) + '</p>' +
            '<p class="text-sm text-gray-400 line-clamp-2 mb-3">' + escapeHtml(p.description || 'No description') + '</p>' +
            '<div class="text-xs text-gray-500">Created ' + dateStr + '</div>' +
        '</div>';
    }).join('');
}

function selectProject(id) {
    state.selectedProject = id;
    var sel = document.getElementById('project-selector');
    sel.value = id;
    showPage('overview');
    toast('Project selected');
}

async function deleteProject(id) {
    if (!confirm('Delete this project? This cannot be undone.')) return;
    try {
        await api.deleteProject(id);
        if (state.selectedProject === id) state.selectedProject = null;
        toast('Project deleted');
        loadProjects();
    } catch (err) {
        toast(err.message, 'error');
    }
}

// ── Traffic ─────────────────────────────────────
async function loadTraffic(projectId) {
    var traffic = await api.getTraffic(projectId);
    state.traffic = Array.isArray(traffic) ? traffic : [];
    renderTraffic();
}

function renderTraffic() {
    var tbody = document.getElementById('traffic-tbody');
    var noTraffic = document.getElementById('no-traffic');
    var tableWrap = document.getElementById('traffic-table-wrap');

    if (state.traffic.length === 0) {
        tableWrap.classList.add('hidden');
        noTraffic.classList.remove('hidden');
        return;
    }
    noTraffic.classList.add('hidden');
    tableWrap.classList.remove('hidden');

    tbody.innerHTML = state.traffic.map(function(r) {
        var time = new Date(r.captured_at).toLocaleTimeString();
        return '<tr class="hover:bg-white/[0.02]">' +
            '<td class="py-2.5 pr-4"><span class="method-badge method-' + r.method + '">' + r.method + '</span></td>' +
            '<td class="py-2.5 pr-4 font-mono text-xs text-gray-300 max-w-xs truncate">' + escapeHtml(r.path) + '</td>' +
            '<td class="py-2.5 pr-4"><span class="text-xs font-mono ' + (r.response_status < 400 ? 'text-neon-green' : 'text-neon-red') + '">' + (r.response_status || '-') + '</span></td>' +
            '<td class="py-2.5 pr-4"><span class="text-xs text-gray-400">' + (r.auth_type_detected || 'none') + '</span></td>' +
            '<td class="py-2.5 pr-4">' + (r.is_sensitive ? '<span class="text-xs text-neon-orange">&#9679; Yes</span>' : '<span class="text-xs text-gray-500">No</span>') + '</td>' +
            '<td class="py-2.5 text-xs text-gray-500">' + time + '</td>' +
        '</tr>';
    }).join('');
}

// ── Campaigns ──────────────────────────────────
async function loadCampaigns(projectId) {
    var campaigns = await api.getCampaigns(projectId);
    state.campaigns = Array.isArray(campaigns) ? campaigns : [];
    renderCampaigns();
}

function renderCampaigns() {
    var list = document.getElementById('scans-list');
    var noScans = document.getElementById('no-scans');

    if (state.campaigns.length === 0) {
        list.innerHTML = '';
        noScans.classList.remove('hidden');
        return;
    }
    noScans.classList.add('hidden');

    list.innerHTML = state.campaigns.map(function(c) {
        var statusClass = 'status-' + c.status;
        var dateStr = new Date(c.created_at).toLocaleString();
        var startBtn = c.status === 'pending' ?
            '<button onclick="startCampaign(' + c.id + ')" class="btn-primary px-3 py-1 text-xs">Start</button>' : '';
        return '<div class="scan-card">' +
            '<div class="flex items-center justify-between mb-2">' +
                '<h3 class="font-semibold">' + escapeHtml(c.name) + '</h3>' +
                '<div class="flex items-center gap-3">' +
                    '<span class="text-xs font-mono ' + statusClass + '">' + c.status.toUpperCase() + '</span>' +
                    startBtn +
                '</div>' +
            '</div>' +
            '<div class="flex items-center gap-4 text-xs text-gray-500">' +
                '<span>Tests: ' + (c.completed_tests || 0) + '/' + (c.total_tests || 0) + '</span>' +
                '<span>Created: ' + dateStr + '</span>' +
            '</div>' +
        '</div>';
    }).join('');
}

async function startCampaign(campaignId) {
    try {
        await api.startCampaign(state.selectedProject, campaignId);
        toast('Campaign started!');
        loadCampaigns(state.selectedProject);
    } catch (err) {
        toast(err.message, 'error');
    }
}

// ── Vulnerabilities ────────────────────────────
async function loadVulnerabilities(projectId) {
    var vulns = await api.getVulnerabilities(projectId);
    state.vulns = Array.isArray(vulns) ? vulns : [];
    renderVulnerabilities();
}

function renderVulnerabilities() {
    var list = document.getElementById('vulns-list');
    var noVulns = document.getElementById('no-vulns');

    if (state.vulns.length === 0) {
        list.innerHTML = '';
        noVulns.classList.remove('hidden');
        return;
    }
    noVulns.classList.add('hidden');

    var severityColors = {
        critical: 'border-l-[#ff3366] bg-red-500/20 text-red-400',
        high: 'border-l-[#ff8800] bg-orange-500/20 text-orange-400',
        medium: 'border-l-[#eab308] bg-yellow-500/20 text-yellow-400',
        low: 'border-l-[#00d4ff] bg-blue-500/20 text-blue-400',
        info: 'border-l-gray-500 bg-gray-500/20 text-gray-400'
    };

    list.innerHTML = state.vulns.map(function(v) {
        var sc = severityColors[v.severity] || severityColors.info;
        var borderColor = sc.split(' ')[0];
        var badgeBg = sc.split(' ')[1];
        var badgeText = sc.split(' ')[2];
        return '<div class="vuln-item ' + borderColor + '">' +
            '<div class="flex items-center justify-between mb-2">' +
                '<div class="flex items-center gap-3">' +
                    '<span class="severity-badge ' + badgeBg + ' ' + badgeText + '">' + (v.severity || 'info').toUpperCase() + '</span>' +
                    '<h3 class="font-semibold">' + escapeHtml(v.vulnerability_type || 'Unknown') + '</h3>' +
                '</div>' +
                '<span class="text-xs text-gray-500">' + (v.status || '') + '</span>' +
            '</div>' +
            '<p class="text-sm text-gray-400 mb-2">' + escapeHtml(v.description || 'No description') + '</p>' +
            '<div class="flex items-center gap-4 text-xs text-gray-500">' +
                '<span class="font-mono">' + escapeHtml(v.affected_endpoint || '') + '</span>' +
                (v.confidence ? '<span>Confidence: ' + v.confidence + '%</span>' : '') +
            '</div>' +
        '</div>';
    }).join('');
}

// ── Auth Configs ───────────────────────────────
async function loadAuthConfigs(projectId) {
    var configs = await api.getAuthConfigs(projectId);
    state.authConfigs = Array.isArray(configs) ? configs : [];
    renderAuthConfigs();
}

function renderAuthConfigs() {
    var list = document.getElementById('auth-configs-list');
    var noConfigs = document.getElementById('no-auth-configs');

    if (state.authConfigs.length === 0) {
        list.innerHTML = '';
        noConfigs.classList.remove('hidden');
        return;
    }
    noConfigs.classList.add('hidden');

    list.innerHTML = state.authConfigs.map(function(c) {
        var roleBadge = c.is_attacker !== false ?
            '<span class="severity-badge bg-red-500/20 text-red-400">ATTACKER</span>' :
            '<span class="severity-badge bg-blue-500/20 text-blue-400">VICTIM</span>';
        return '<div class="auth-config-item">' +
            '<div class="flex items-center justify-between mb-2">' +
                '<div class="flex items-center gap-3">' +
                    roleBadge +
                    '<h3 class="font-semibold">' + escapeHtml(c.role_name) + '</h3>' +
                '</div>' +
                '<div class="flex items-center gap-2">' +
                    '<span class="text-xs text-gray-500 font-mono">' + (c.auth_type || '') + '</span>' +
                    '<button onclick="deleteAuthConfig(' + c.id + ')" class="text-gray-500 hover:text-red-400" title="Delete">' +
                        '<svg class="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M19 7l-.867 12.142A2 2 0 0116.138 21H7.862a2 2 0 01-1.995-1.858L5 7m5 4v6m4-6v6m1-10V4a1 1 0 00-1-1h-4a1 1 0 00-1 1v3M4 7h16"/></svg>' +
                    '</button>' +
                '</div>' +
            '</div>' +
            '<div class="text-xs text-gray-500 font-mono truncate">' + escapeHtml((c.token_value || '').substring(0, 60) + '...') + '</div>' +
        '</div>';
    }).join('');
}

async function deleteAuthConfig(configId) {
    if (!confirm('Delete this auth config?')) return;
    try {
        await api.deleteAuthConfig(state.selectedProject, configId);
        toast('Auth config deleted');
        loadAuthConfigs(state.selectedProject);
    } catch (err) {
        toast(err.message, 'error');
    }
}

// ── Project selector ───────────────────────────
function populateProjectSelector() {
    var sel = document.getElementById('project-selector');
    var currentVal = sel.value;
    sel.innerHTML = '<option value="">Select Project</option>';
    state.projects.forEach(function(p) {
        var opt = document.createElement('option');
        opt.value = p.id;
        opt.textContent = p.name;
        sel.appendChild(opt);
    });
    if (state.selectedProject) sel.value = state.selectedProject;
    else if (currentVal) sel.value = currentVal;
}

document.getElementById('project-selector').addEventListener('change', function() {
    var val = this.value;
    state.selectedProject = val ? parseInt(val) : null;
    loadPageData(state.currentPage);
});

// ── Logout ──────────────────────────────────────
document.getElementById('logout-btn').addEventListener('click', function() {
    localStorage.removeItem('idoradar_token');
    window.location.href = '/static/login.html';
});

// ── Form handlers ──────────────────────────────

// New project
document.getElementById('new-project-form').addEventListener('submit', async function(e) {
    e.preventDefault();
    try {
        var project = await api.createProject(
            document.getElementById('project-name').value,
            document.getElementById('project-url').value,
            document.getElementById('project-desc').value
        );
        document.getElementById('new-project-modal').classList.add('hidden');
        this.reset();
        toast('Project created!');
        state.selectedProject = project.id;
        await loadProjects();
        document.getElementById('project-selector').value = project.id;
        showPage('overview');
    } catch (err) {
        toast(err.message, 'error');
    }
});

// Capture traffic
document.getElementById('capture-form').addEventListener('submit', async function(e) {
    e.preventDefault();
    if (!state.selectedProject) { toast('Select a project first', 'error'); return; }
    try {
        var headersStr = document.getElementById('cap-headers').value;
        var headers = null;
        if (headersStr) {
            try { headers = JSON.parse(headersStr); } catch(e) { toast('Invalid JSON headers', 'error'); return; }
        }
        await api.captureRequest(state.selectedProject, {
            method: document.getElementById('cap-method').value,
            url: document.getElementById('cap-url').value,
            path: document.getElementById('cap-path').value,
            request_headers: headers,
            request_body: document.getElementById('cap-body').value || null,
            response_status: parseInt(document.getElementById('cap-status').value) || null,
            response_body: document.getElementById('cap-response').value || null
        });
        document.getElementById('capture-modal').classList.add('hidden');
        this.reset();
        toast('Request captured!');
        loadTraffic(state.selectedProject);
    } catch (err) {
        toast(err.message, 'error');
    }
});

// New scan
document.getElementById('scan-form').addEventListener('submit', async function(e) {
    e.preventDefault();
    if (!state.selectedProject) { toast('Select a project first', 'error'); return; }
    try {
        var types = [];
        document.querySelectorAll('.scan-type:checked').forEach(function(cb) { types.push(cb.value); });
        if (types.length === 0) { toast('Select at least one test type', 'error'); return; }
        await api.createCampaign(state.selectedProject, document.getElementById('scan-name').value, types);
        document.getElementById('scan-modal').classList.add('hidden');
        this.reset();
        toast('Campaign created!');
        loadCampaigns(state.selectedProject);
    } catch (err) {
        toast(err.message, 'error');
    }
});

// Auth config
document.getElementById('auth-config-form').addEventListener('submit', async function(e) {
    e.preventDefault();
    if (!state.selectedProject) { toast('Select a project first', 'error'); return; }
    try {
        await api.createAuthConfig(state.selectedProject, {
            role_name: document.getElementById('ac-role').value,
            auth_type: document.getElementById('ac-type').value,
            token_value: document.getElementById('ac-token').value,
            is_attacker: document.getElementById('ac-attacker').checked
        });
        document.getElementById('auth-config-modal').classList.add('hidden');
        this.reset();
        toast('Auth config added!');
        loadAuthConfigs(state.selectedProject);
    } catch (err) {
        toast(err.message, 'error');
    }
});

// ── Modal close on backdrop click ──────────────
document.querySelectorAll('.modal-overlay').forEach(function(overlay) {
    overlay.addEventListener('click', function(e) {
        if (e.target === this) this.classList.add('hidden');
    });
});

// ── Utility ─────────────────────────────────────
function escapeHtml(str) {
    if (!str) return '';
    var div = document.createElement('div');
    div.textContent = str;
    return div.innerHTML;
}

// ── Decode JWT for user display ─────────────────
function parseJwt(token) {
    try {
        var base64Url = token.split('.')[1];
        var base64 = base64Url.replace(/-/g, '+').replace(/_/g, '/');
        return JSON.parse(atob(base64));
    } catch(e) { return null; }
}

// ── Initialize ─────────────────────────────────
(async function init() {
    var token = localStorage.getItem('idoradar_token');
    if (token) {
        var payload = parseJwt(token);
        if (payload && payload.sub) {
            document.getElementById('user-avatar').textContent = payload.sub.charAt(0).toUpperCase();
            document.getElementById('user-name').textContent = 'User #' + payload.sub;
        }
    }

    // Load projects for selector
    try {
        var projects = await api.getProjects();
        state.projects = Array.isArray(projects) ? projects : [];
        populateProjectSelector();
        if (state.projects.length > 0 && !state.selectedProject) {
            state.selectedProject = state.projects[0].id;
            document.getElementById('project-selector').value = state.selectedProject;
        }
    } catch(e) { console.error('Failed to load projects', e); }

    showPage('overview');
})();
