/**
 * IDORadar API Client
 * Handles all communication with the FastAPI backend.
 */
const API_BASE = window.location.origin;

const api = {
    _token: function() {
        return localStorage.getItem('idoradar_token');
    },

    _headers: function(extra) {
        var h = { 'Content-Type': 'application/json' };
        var token = this._token();
        if (token) h['Authorization'] = 'Bearer ' + token;
        if (extra) Object.assign(h, extra);
        return h;
    },

    _request: async function(method, path, body) {
        var opts = {
            method: method,
            headers: this._headers()
        };
        if (body !== undefined) opts.body = JSON.stringify(body);
        var resp = await fetch(API_BASE + path, opts);
        if (resp.status === 401) {
            localStorage.removeItem('idoradar_token');
            window.location.href = '/static/login.html';
            throw new Error('Session expired');
        }
        var data;
        try { data = await resp.json(); } catch(e) { data = null; }
        if (!resp.ok) {
            var msg = 'Request failed';
            if (data && data.detail) {
                msg = typeof data.detail === 'string' ? data.detail : JSON.stringify(data.detail);
            }
            throw new Error(msg);
        }
        return data;
    },

    // ── Auth ──────────────────────────────────────────
    register: function(email, username, password) {
        return this._request('POST', '/api/auth/register', { email: email, username: username, password: password });
    },
    login: function(username, password) {
        return this._request('POST', '/api/auth/login', { username: username, password: password });
    },

    // ── Projects ─────────────────────────────────────
    getProjects: function() {
        return this._request('GET', '/api/projects/');
    },
    getProject: function(id) {
        return this._request('GET', '/api/projects/' + id);
    },
    createProject: function(name, baseUrl, description) {
        return this._request('POST', '/api/projects/', { name: name, base_url: baseUrl, description: description || '' });
    },
    deleteProject: function(id) {
        return this._request('DELETE', '/api/projects/' + id);
    },

    // ── Traffic ─────────────────────────────────────
    getTraffic: function(projectId) {
        return this._request('GET', '/api/projects/' + projectId + '/traffic/');
    },
    getEndpoints: function(projectId) {
        return this._request('GET', '/api/projects/' + projectId + '/traffic/endpoints');
    },
    captureRequest: function(projectId, data) {
        return this._request('POST', '/api/projects/' + projectId + '/traffic/capture', data);
    },
    deleteRequest: function(projectId, requestId) {
        return this._request('DELETE', '/api/projects/' + projectId + '/traffic/' + requestId);
    },

    // ── Auth Configs ────────────────────────────────
    getAuthConfigs: function(projectId) {
        return this._request('GET', '/api/projects/' + projectId + '/auth-configs/');
    },
    createAuthConfig: function(projectId, data) {
        return this._request('POST', '/api/projects/' + projectId + '/auth-configs/', data);
    },
    deleteAuthConfig: function(projectId, configId) {
        return this._request('DELETE', '/api/projects/' + projectId + '/auth-configs/' + configId);
    },

    // ── Testing ─────────────────────────────────────
    getCampaigns: function(projectId) {
        return this._request('GET', '/api/projects/' + projectId + '/tests/');
    },
    createCampaign: function(projectId, name, testTypes) {
        return this._request('POST', '/api/projects/' + projectId + '/tests/', { name: name, test_types: testTypes });
    },
    startCampaign: function(projectId, campaignId) {
        return this._request('POST', '/api/projects/' + projectId + '/tests/' + campaignId + '/start');
    },
    getCampaign: function(projectId, campaignId) {
        return this._request('GET', '/api/projects/' + projectId + '/tests/' + campaignId);
    },
    getCampaignResults: function(projectId, campaignId) {
        return this._request('GET', '/api/projects/' + projectId + '/tests/' + campaignId + '/results');
    },

    // ── Vulnerabilities ─────────────────────────────
    getVulnerabilities: function(projectId) {
        return this._request('GET', '/api/projects/' + projectId + '/vulnerabilities/');
    },
    getVulnSummary: function(projectId) {
        return this._request('GET', '/api/projects/' + projectId + '/vulnerabilities/summary');
    },
    getVulnerability: function(projectId, vulnId) {
        return this._request('GET', '/api/projects/' + projectId + '/vulnerabilities/' + vulnId);
    },

    // ── Reports ─────────────────────────────────────
    getReportJson: function(projectId, campaignId) {
        return this._request('GET', '/api/projects/' + projectId + '/reports/campaigns/' + campaignId + '/json');
    }
};
