(function () {
    "use strict";

    const state = {
        currentPage: 1,
        currentLimit: 10
    };

    async function fetchData() {
        const cveId = document.getElementById('filter-cve-id')?.value;
        const startDate = document.getElementById('filter-start-date')?.value;
        const endDate = document.getElementById('filter-end-date')?.value;

        if (startDate && endDate) {
            const s = new Date(startDate);
            const e = new Date(endDate);
            const diffDays = Math.ceil(Math.abs(e - s) / (1000 * 60 * 60 * 24));
            if (diffDays > 120) {
                alert("Date range must be within 120 days as per NVD API policy.");
                return;
            }
        }

        let url = `/api/cves/list?page=${state.currentPage}&limit=${state.currentLimit}`;
        if (cveId) url += `&cve_id=${encodeURIComponent(cveId)}`;
        if (startDate) url += `&start_date=${startDate}`;
        if (endDate) url += `&end_date=${endDate}`;

        try {
            const response = await fetch(url);
            const result = await response.json();

            if (response.ok) {
                renderTable(result.data);
                const totalEl = document.getElementById('total-records');
                if (totalEl) totalEl.innerText = `Total Records: ${result.total_records.toLocaleString()}`;
                updatePagination(result.total_records);
            }
        } catch (error) {
            console.error('Fetch error:', error);
        }
    }

    function renderTable(data) {
        const tbody = document.getElementById('cve-body');
        if (!tbody) return;

        tbody.innerHTML = '';
        data.forEach(cve => {
            const tr = document.createElement('tr');
            tr.onclick = () => { globalThis.location.href = `/cves/${cve.id}`; };
            tr.innerHTML = `
                <td>${cve.id}</td>
                <td>${cve.identifier}</td>
                <td>${cve.published}</td>
                <td>${cve.lastModified}</td>
                <td><span class="status-badge status-${cve.status.toLowerCase()}">${cve.status}</span></td>
            `;
            tbody.appendChild(tr);
        });
    }

    function updatePagination(total) {
        const totalPages = Math.ceil(total / state.currentLimit);
        const infoEl = document.getElementById('page-info');
        if (infoEl) infoEl.innerText = `Page ${state.currentPage} of ${totalPages || 1}`;

        const prevBtn = document.getElementById('prev-btn');
        const nextBtn = document.getElementById('next-btn');
        if (prevBtn) prevBtn.disabled = state.currentPage === 1;
        if (nextBtn) nextBtn.disabled = state.currentPage >= totalPages || totalPages === 0;
    }

    function nextPage() {
        state.currentPage++;
        fetchData();
    }

    function prevPage() {
        if (state.currentPage > 1) {
            state.currentPage--;
            fetchData();
        }
    }

    function changeLimit() {
        const limitSelect = document.getElementById('results-per-page');
        if (limitSelect) {
            state.currentLimit = Number.parseInt(limitSelect.value, 10);
            state.currentPage = 1;
            fetchData();
        }
    }

    async function fetchDetails(cveId) {
        try {
            const response = await fetch(`/api/cves/${cveId}`);
            const data = await response.json();
            if (!response.ok) return;

            document.getElementById('cve-id').innerText = data.id;
            document.getElementById('cve-description').innerText = data.description;

            renderMetrics('metrics-v3', data.metrics.v3);
            renderMetrics('metrics-v2', data.metrics.v2);

            const cpeBody = document.getElementById('cpe-body');
            if (cpeBody) {
                cpeBody.innerHTML = '';
                data.cpes.forEach(cpe => {
                    const tr = document.createElement('tr');
                    tr.innerHTML = `
                        <td>${cpe.criteria}</td>
                        <td>${cpe.matchCriteriaId}</td>
                        <td style="color: ${cpe.vulnerable === 'Yes' ? 'var(--success)' : 'var(--danger)'}">${cpe.vulnerable}</td>
                    `;
                    cpeBody.appendChild(tr);
                });
            }
        } catch (error) {
            console.error('Error fetching details:', error);
        }
    }

    function renderMetrics(containerId, metrics) {
        const container = document.getElementById(containerId);
        if (!container) return;
        container.innerHTML = '';

        if (!metrics || metrics.length === 0) {
            container.innerHTML = '<p style="color: var(--text-secondary);">No metrics available</p>';
            return;
        }

        metrics.forEach(m => {
            const div = document.createElement('div');
            div.className = 'metric-card';
            div.innerHTML = `
                <div style="font-size: 0.75rem; color: var(--text-secondary); margin-bottom: 0.5rem;">${m.version} - ${m.severity || 'N/A'}</div>
                <div class="metric-value">${m.score || 'N/A'}</div>
                <div style="font-size: 0.75rem; color: var(--text-secondary); margin-top: 0.5rem; word-break: break-all;">${m.vector}</div>
                <div style="display: flex; justify-content: space-between; margin-top: 1rem; font-size: 0.75rem;">
                    <span>Exploitability: ${m.exploitability || 'N/A'}</span>
                    <span>Impact: ${m.impact || 'N/A'}</span>
                </div>
            `;
            container.appendChild(div);
        });
    }

    // Expose functions globally for HTML
    globalThis.fetchData = fetchData;
    globalThis.nextPage = nextPage;
    globalThis.prevPage = prevPage;
    globalThis.changeLimit = changeLimit;
    globalThis.fetchDetails = fetchDetails;

    document.addEventListener('DOMContentLoaded', () => {
        if (document.getElementById('cve-table')) fetchData();
    });

})();
