const form = document.getElementById("predictionForm");
const resultBox = document.getElementById("resultBox");
const resultTitle = document.getElementById("resultTitle");
const resultText = document.getElementById("resultText");
const mlConfidenceValue = document.getElementById("mlConfidenceValue");
const threatLevelValue = document.getElementById("threatLevelValue");
const requestsValue = document.getElementById("requestsValue");
const blockedValue = document.getElementById("blockedValue");
const criticalAlertsValue = document.getElementById("criticalAlertsValue");
const systemLoadValue = document.getElementById("systemLoadValue");
const cpuLoadValue = document.getElementById("cpuLoadValue");
const cpuLoadBar = document.getElementById("cpuLoadBar");
const memoryUsageValue = document.getElementById("memoryUsageValue");
const memoryUsageBar = document.getElementById("memoryUsageBar");
const cpuLoadLarge = document.getElementById("cpuLoadLarge");
const memoryUsageLarge = document.getElementById("memoryUsageLarge");
const alertsList = document.getElementById("alertsList");
const alertsGridView = document.getElementById("alertsGridView");
const threatTableBody = document.getElementById("threatTableBody");
const blacklistTableBody = document.getElementById("blacklistTableBody");
const ipSearch = document.getElementById("ipSearch");
const ipSearchSecondary = document.getElementById("ipSearchSecondary");
const addIpButton = document.getElementById("addIpButton");
const addIpButtonSecondary = document.getElementById("addIpButtonSecondary");
const trafficChart = document.getElementById("trafficChart");
const navLinks = Array.from(document.querySelectorAll(".nav-link[data-view]"));
const viewSections = Array.from(document.querySelectorAll(".view-section"));
const pageTitle = document.getElementById("pageTitle");
const ipModal = document.getElementById("ipModal");
const ipForm = document.getElementById("ipForm");
const ipFormError = document.getElementById("ipFormError");

const viewTitles = {
    dashboard: "Intrusion Prediction Overview",
    alerts: "Live Alerts",
    health: "System Health",
    blacklist: "IP Blacklist",
    forensics: "Forensics",
    settings: "Settings"
};

const alerts = [
    {
        title: "Brute Force Attempt",
        severity: "High",
        time: "20/5/2024, 4:15:00 pm",
        description: "Multiple failed SSH login attempts detected from a single source.",
        ip: "192.168.1.105",
        status: "New"
    },
    {
        title: "Port Scan",
        severity: "Medium",
        time: "20/5/2024, 4:32:00 pm",
        description: "Sequential TCP port sweeping detected across server endpoints.",
        ip: "45.122.3.15",
        status: "Investigating"
    },
    {
        title: "SQL Injection Pattern",
        severity: "Critical",
        time: "20/5/2024, 4:48:00 pm",
        description: "Payload resembles a database exploitation signature in login traffic.",
        ip: "103.89.44.201",
        status: "Blocked"
    }
];

const trafficSeries = [400, 330, 300, 310, 500, 780, 1010, 1190, 1180, 1110, 920, 680, 560, 450];
const anomalySeries = [4, 5, 6, 8, 9, 12, 16, 18, 15, 12, 10, 7, 5, 4];
let threatItems = [];

function severityClass(severity) {
    return `severity-${severity.toLowerCase()}`;
}

function createAlertMarkup(alert) {
    return `
        <article class="alert-card">
            <div class="alert-head">
                <h4>${alert.title}</h4>
                <span class="severity-pill ${severityClass(alert.severity)}">${alert.severity}</span>
            </div>
            <p class="alert-meta">${alert.time}</p>
            <p>${alert.description}</p>
            <div class="alert-footer">
                <span class="alert-ip">${alert.ip}</span>
                <span class="alert-status">${alert.status}</span>
            </div>
        </article>
    `;
}

function renderAlerts() {
    const markup = alerts.map(createAlertMarkup).join("");
    alertsList.innerHTML = markup;
    alertsGridView.innerHTML = markup;
}

function switchView(view) {
    navLinks.forEach((link) => {
        link.classList.toggle("active", link.dataset.view === view);
    });

    viewSections.forEach((section) => {
        section.classList.toggle("active", section.dataset.section === view);
    });

    pageTitle.textContent = viewTitles[view] || "SentinelScope";
}

function createThreatRow(item) {
    return `
        <tr>
            <td><a href="#" class="ip-link">${item.ipAddress}</a></td>
            <td><span class="reputation-pill ${item.reputation.toLowerCase()}">${item.reputation}</span></td>
            <td>${item.category}</td>
            <td>${item.lastSeen}</td>
            <td><button type="button" class="danger-action" data-delete-ip="${item.ipAddress}">Delete</button></td>
        </tr>
    `;
}

function renderThreatTables(filter = "") {
    const query = filter.trim().toLowerCase();
    const rows = threatItems
        .filter((item) => item.ipAddress.toLowerCase().includes(query))
        .map(createThreatRow)
        .join("");

    threatTableBody.innerHTML = rows;
    blacklistTableBody.innerHTML = rows;
}

async function loadThreats(filter = "") {
    const response = await fetch(`/api/threats?search=${encodeURIComponent(filter)}`);
    const data = await response.json();
    threatItems = data.items || [];
    renderThreatTables(filter);
    blockedValue.textContent = String(220 + threatItems.length * 4);
}

function drawChart() {
    const width = 760;
    const height = 320;
    const paddingLeft = 48;
    const paddingRight = 22;
    const paddingTop = 18;
    const paddingBottom = 28;
    const innerWidth = width - paddingLeft - paddingRight;
    const innerHeight = height - paddingTop - paddingBottom;
    const maxValue = 1200;

    const buildLine = (series, scale = 1) => series.map((value, index) => {
        const x = paddingLeft + (innerWidth * index) / (series.length - 1);
        const y = paddingTop + innerHeight - ((value * scale) / maxValue) * innerHeight;
        return `${x},${y}`;
    }).join(" ");

    const trafficPoints = buildLine(trafficSeries);
    const anomalyPoints = buildLine(anomalySeries, 20);

    const gridLines = [0, 300, 600, 900, 1200].map((value) => {
        const y = paddingTop + innerHeight - (value / maxValue) * innerHeight;
        return `
            <line class="chart-grid-line" x1="${paddingLeft}" y1="${y}" x2="${width - paddingRight}" y2="${y}"></line>
            <text class="chart-label" x="4" y="${y + 5}">${value}</text>
        `;
    }).join("");

    trafficChart.innerHTML = `
        ${gridLines}
        <polygon class="chart-main-area" points="${paddingLeft},${height - paddingBottom} ${trafficPoints} ${width - paddingRight},${height - paddingBottom}"></polygon>
        <polyline class="chart-main-line" points="${trafficPoints}"></polyline>
        <polyline class="chart-secondary-line" points="${anomalyPoints}"></polyline>
    `;
    const tooltip = document.getElementById("chartTooltip");

// Create hover points
trafficSeries.forEach((value, index) => {
    const x = paddingLeft + (innerWidth * index) / (trafficSeries.length - 1);
    const y = paddingTop + innerHeight - (value / maxValue) * innerHeight;

    const circle = document.createElementNS("http://www.w3.org/2000/svg", "circle");
    circle.setAttribute("cx", x);
    circle.setAttribute("cy", y);
    circle.setAttribute("r", 5);
    circle.setAttribute("fill", "#00e0ff");

    // HOVER EVENTS
    circle.addEventListener("mouseenter", (e) => {
        tooltip.classList.remove("hidden");
        tooltip.innerHTML = `
            <strong>${index * 2}:00</strong><br>
            Traffic: ${value}
        `;
    });

    circle.addEventListener("mousemove", (e) => {
        tooltip.style.left = e.pageX + "px";
        tooltip.style.top = e.pageY + "px";
    });

    circle.addEventListener("mouseleave", () => {
        tooltip.classList.add("hidden");
    });

    trafficChart.appendChild(circle);
});
// 🔥 HOVER FOR ANOMALY LINE
anomalySeries.forEach((value, index) => {
    const x = paddingLeft + (innerWidth * index) / (anomalySeries.length - 1);
    const y = paddingTop + innerHeight - ((value * 20) / maxValue) * innerHeight;

    const circle = document.createElementNS("http://www.w3.org/2000/svg", "circle");
    circle.setAttribute("cx", x);
    circle.setAttribute("cy", y);
    circle.setAttribute("r", 4);
    circle.setAttribute("fill", "#7ef9a9"); // greenish like image

    // HOVER EVENTS
    circle.addEventListener("mouseenter", () => {
        tooltip.classList.remove("hidden");
        tooltip.innerHTML = `
            <strong>${index * 2}:00</strong><br>
            Anomalies: ${value}
        `;
    });

    circle.addEventListener("mousemove", (e) => {
        tooltip.style.left = e.pageX + "px";
        tooltip.style.top = e.pageY + "px";
    });

    circle.addEventListener("mouseleave", () => {
        tooltip.classList.add("hidden");
    });

    trafficChart.appendChild(circle);
});
}

async function loadModelInfo() {
    const response = await fetch("/api/model-info");
    const data = await response.json();
    mlConfidenceValue.textContent = `${data.accuracy}%`;
    requestsValue.textContent = Intl.NumberFormat("en-US").format(1450 + data.trainingSize);

    const cpuLoad = 10 + data.features.length;
    const memoryUsage = 24 + data.trainingSize / 4;
    cpuLoadValue.textContent = `${cpuLoad}%`;
    cpuLoadBar.style.width = `${cpuLoad}%`;
    memoryUsageValue.textContent = `${memoryUsage}%`;
    memoryUsageBar.style.width = `${memoryUsage}%`;
    cpuLoadLarge.textContent = `${cpuLoad}%`;
    memoryUsageLarge.textContent = `${memoryUsage}%`;
}

function openModal() {
    ipModal.classList.remove("hidden");
    ipFormError.classList.add("hidden");
    ipFormError.textContent = "";
}

function closeModal() {
    ipModal.classList.add("hidden");
    ipForm.reset();
}

async function deleteIp(ipAddress) {
    await fetch(`/api/threats?ipAddress=${encodeURIComponent(ipAddress)}`, {
        method: "DELETE"
    });
    const activeFilter = ipSearch.value || ipSearchSecondary.value || "";
    ipSearch.value = activeFilter;
    ipSearchSecondary.value = activeFilter;
    await loadThreats(activeFilter);
}

form.addEventListener("submit", async (event) => {
    event.preventDefault();

    const formData = new FormData(form);
    const response = await fetch("/api/predict", {
        method: "POST",
        headers: {
            "Content-Type": "application/x-www-form-urlencoded"
        },
        body: new URLSearchParams(formData)
    });

    const data = await response.json();

    if (data.error) {
        resultBox.className = "result-card danger";
        resultTitle.textContent = "Input error";
        resultText.textContent = data.error;
        return;
    }

    const isIntrusion = data.label === "Intrusion";
    resultBox.className = `result-card ${isIntrusion ? "danger" : "safe"}`;
    resultTitle.textContent = data.label;
    resultText.textContent = `Confidence score: ${data.probability}%`;
    threatLevelValue.textContent = isIntrusion ? "Critical" : "Guarded";
    criticalAlertsValue.textContent = isIntrusion ? "4" : "1";
    systemLoadValue.textContent = isIntrusion ? "18.6%" : "9.8%";
});

navLinks.forEach((link) => {
    link.addEventListener("click", () => switchView(link.dataset.view));
});

function syncSearch(value) {
    ipSearch.value = value;
    ipSearchSecondary.value = value;
    loadThreats(value);
}

ipSearch.addEventListener("input", () => syncSearch(ipSearch.value));
ipSearchSecondary.addEventListener("input", () => syncSearch(ipSearchSecondary.value));

addIpButton.addEventListener("click", openModal);
addIpButtonSecondary.addEventListener("click", openModal);

document.querySelectorAll("[data-close-modal]").forEach((element) => {
    element.addEventListener("click", closeModal);
});

ipForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const formData = new FormData(ipForm);
    const body = new URLSearchParams(formData);
    const response = await fetch("/api/threats", {
        method: "POST",
        headers: {
            "Content-Type": "application/x-www-form-urlencoded"
        },
        body
    });

    const data = await response.json();
    if (!response.ok) {
        ipFormError.textContent = data.error || "Unable to add IP.";
        ipFormError.classList.remove("hidden");
        return;
    }

    threatItems = data.items || [];
    renderThreatTables(ipSearch.value || ipSearchSecondary.value || "");
    blockedValue.textContent = String(220 + threatItems.length * 4);
    closeModal();
    switchView("blacklist");
});

document.addEventListener("click", async (event) => {
    const target = event.target;
    if (!(target instanceof HTMLElement)) {
        return;
    }

    const ipAddress = target.dataset.deleteIp;
    if (ipAddress) {
        await deleteIp(ipAddress);
    }
});

renderAlerts();
drawChart();
switchView("dashboard");

Promise.all([loadModelInfo(), loadThreats()]).catch(() => {
    mlConfidenceValue.textContent = "Unavailable";
});
