document.addEventListener("DOMContentLoaded", function () {

    console.log("CyberGuard Dashboard loaded successfully.");

    const navigationLinks = document.querySelectorAll(".nav-link");

    navigationLinks.forEach(function (link) {

        link.addEventListener("click", function () {

            navigationLinks.forEach(function (item) {
                item.classList.remove("active");
            });

            this.classList.add("active");

        });

    });

});


document.addEventListener("DOMContentLoaded", function () {

    const searchInput = document.getElementById("incidentSearch");
    const clearFiltersButton = document.getElementById("clearFilters");
    const statusFilter = document.getElementById("statusFilter");
    const predictionFilter = document.getElementById("predictionFilter");
    const severityFilter = document.getElementById("severityFilter");
    const analystFilter = document.getElementById("analystFilter");
    const ageFilter = document.getElementById("ageFilter");
    const escalationFilter = document.getElementById("escalationFilter");
    const prioritySort = document.getElementById("prioritySort");

    const rows = [...document.querySelectorAll(".incident-row")];
    const originalRows = [...rows];
    const noResults = document.getElementById("noMatchingIncidents");
    const visibleIncidentCount = document.getElementById("visibleIncidentCount");

    if (!searchInput || !statusFilter || !predictionFilter ||
        !severityFilter || !prioritySort || !analystFilter) {
        return;
    }

    const predictions = [...new Set(
        rows.map(row => row.dataset.prediction)
    )].filter(Boolean).sort();

    predictions.forEach(prediction => {

        const option = document.createElement("option");
        option.value = prediction;
        option.textContent = prediction.toUpperCase();

        predictionFilter.appendChild(option);

    });

    function sortIncidents() {

        const sortOrder = prioritySort.value;
        const tableBody = rows[0]?.parentElement;

        if (!tableBody) return;

        let sortedRows = [...originalRows];

        if (sortOrder === "high") {

            sortedRows.sort((a, b) =>
                Number(b.dataset.priority) - Number(a.dataset.priority)
            );

        } else if (sortOrder === "low") {

            sortedRows.sort((a, b) =>
                Number(a.dataset.priority) - Number(b.dataset.priority)
            );

        }

        sortedRows.forEach(row => tableBody.appendChild(row));

        filterIncidents();

    }

    function filterIncidents() {

        const searchText = searchInput.value.toLowerCase().trim();
        const selectedStatus = statusFilter.value;
        const selectedPrediction = predictionFilter.value;
        const selectedSeverity = severityFilter.value;
        const selectedAnalyst = analystFilter.value;

        let visibleCount = 0;

        rows.forEach(row => {

            const incidentId = row.dataset.incidentId;
            const capture = row.dataset.capture;
            const status = row.dataset.status;
            const prediction = row.dataset.prediction;
            const severity = row.dataset.severity;

            const analystCell = row.querySelector(".assigned-analyst-cell");
            const assignedAnalyst = analystCell
                ? analystCell.textContent.trim().toLowerCase()
                : "unassigned";

            const matchesSearch =
                incidentId.includes(searchText) ||
                capture.includes(searchText) ||
                status.toLowerCase().includes(searchText) ||
                prediction.toLowerCase().includes(searchText) ||
                severity.toLowerCase().includes(searchText) ||
                assignedAnalyst.includes(searchText);

            const matchesStatus =
                !selectedStatus || status === selectedStatus;

            const matchesPrediction =
                !selectedPrediction || prediction === selectedPrediction;

            const matchesSeverity =
                !selectedSeverity || severity === selectedSeverity;

            const matchesAnalyst =
                !selectedAnalyst || assignedAnalyst === selectedAnalyst;

            const ageValue = ageFilter.value;

            const ageElement = row.querySelector(".incident-age[data-created]");
            let matchesAge = true;

            if (ageValue && ageElement) {
                const createdDate = new Date(ageElement.dataset.created.replace(" ", "T"));
                const ageMinutes = (new Date() - createdDate) / 60000;

                if (ageValue === "under1") {
                   matchesAge = ageMinutes < 60;
                } else if (ageValue === "1to24") {
                   matchesAge = ageMinutes >= 60 && ageMinutes < 1440;
                } else if (ageValue === "over24") {
                   matchesAge = ageMinutes >= 1440;
                }
            } else if (ageValue && !ageElement) {
                matchesAge = false;
            }
            const escalationValue = escalationFilter.value;

            const escalationElement = row.querySelector(".escalation-indicator");
            let matchesEscalation = true;

            if (escalationValue && escalationElement) {
                const escalationText = escalationElement.textContent.trim().toLowerCase();

                if (escalationValue === "escalated") {
                    matchesEscalation = escalationText === "escalated";
                } else if (escalationValue === "normal") {
                    matchesEscalation = escalationText === "normal";
                }
            } else if (escalationValue && !escalationElement) {
                matchesEscalation = false;
            }


            const showRow =
                matchesSearch &&
                matchesStatus &&
                matchesPrediction &&
                matchesSeverity &&
                matchesAnalyst &&
                matchesAge &&
                matchesEscalation;


            row.hidden = !showRow;

            if (showRow) {
                visibleCount++;
            }

        });

        if (noResults) {
            noResults.hidden = visibleCount !== 0;
        }

        if (visibleIncidentCount) {
            visibleIncidentCount.textContent = visibleCount;
        }

    }

    searchInput.addEventListener("input", filterIncidents);
    statusFilter.addEventListener("change", filterIncidents);
    predictionFilter.addEventListener("change", filterIncidents);
    severityFilter.addEventListener("change", filterIncidents);
    analystFilter.addEventListener("change", filterIncidents);
    ageFilter.addEventListener("change", filterIncidents);
    escalationFilter.addEventListener("change", filterIncidents);
    prioritySort.addEventListener("change", sortIncidents);


    clearFiltersButton.addEventListener("click", function () {

    searchInput.value = "";
    statusFilter.value = "";
    predictionFilter.value = "";
    severityFilter.value = "";
    analystFilter.value = "";
    ageFilter.value = "";
    escalationFilter.value = "";
    prioritySort.value = "";

    sortIncidents();

});

    filterIncidents();

});


document.addEventListener("DOMContentLoaded", function () {

    const rows = document.querySelectorAll(".incident-row");

    function createChart(containerId, dataAttribute) {

        const container = document.getElementById(containerId);

        if (!container) return;

        const counts = {};

        rows.forEach(row => {

            const value = row.dataset[dataAttribute];

            if (value) {

                const label = value.toUpperCase();

                counts[label] = (counts[label] || 0) + 1;

            }

        });

        if (containerId === "predictionChart") {

            ["MANUAL", "ATTACK", "BENIGN"].forEach(label => {

                counts[label] = counts[label] || 0;

            });

        }

        container.innerHTML = "";

        let entries = Object.entries(counts);

        if (containerId === "severityChart") {

            ["HIGH", "MEDIUM", "LOW"].forEach(label => {
            counts[label] = counts[label] || 0;
            });

            entries = ["HIGH", "MEDIUM", "LOW"].map(label => [
            label,
            counts[label]
            ]);

        }

        if (entries.length === 0) {

            container.textContent = "No incident records available.";
            return;

        }

        const maxCount = Math.max(...entries.map(item => item[1]), 1);
        const totalCount = entries.reduce((sum, item) => sum + item[1], 0);

        entries.forEach(([label, count]) => {

            const chartRow = document.createElement("div");
            chartRow.className = "chart-row";

            const heading = document.createElement("div");
            heading.className = "chart-label";

            const name = document.createElement("span");
            name.textContent = label;

            const value = document.createElement("strong");
            if (containerId === "severityChart") {

                const percentage = totalCount > 0
                    ? (count / totalCount * 100).toFixed(1)
                    : "0.0";

                value.textContent = `${count} (${percentage}%)`;

            } else {

                value.textContent = count;

            }

            heading.append(name, value);

            const track = document.createElement("div");
            track.className = "chart-track";

            const bar = document.createElement("div");
            bar.className = "chart-fill";
            if (containerId === "severityChart") {
                bar.classList.add("severity-chart-" + label.toLowerCase());
            }

            bar.style.width = (count / maxCount * 100) + "%";

            track.appendChild(bar);

            chartRow.append(heading, track);

            container.appendChild(chartRow);

        });

    }

    createChart("statusChart", "status");
    createChart("predictionChart", "prediction");
    createChart("severityChart", "severity");

});
document.addEventListener("DOMContentLoaded", function () {

    const incidentForm = document.querySelector(".incident-form");
    const noteInput = document.getElementById("note");

    if (!incidentForm || !noteInput) {
        return;
    }

    incidentForm.addEventListener("submit", function (event) {

        const note = noteInput.value.trim();

        if (note.length < 3) {

            event.preventDefault();

            alert("Please enter at least 3 characters in your investigation notes.");

            noteInput.focus();

        }

    });

});

// AUTOMATIC AI REFRESH STATUS

document.addEventListener("DOMContentLoaded", function () {

    const statusMessage = document.querySelector(".ai-status-message");
    const statusIndicator = document.querySelector(".ai-status-indicator");

    if (!statusMessage || !statusIndicator) return;

    async function updateAIStatus() {

        try {

            const response = await fetch("/ai-refresh-status");

            if (!response.ok) return;

            const data = await response.json();

            statusMessage.textContent = data.message;

            statusIndicator.className = "ai-status-indicator";

            if (data.status === "Running") {
                statusIndicator.classList.add("running");
                statusIndicator.textContent = "ANALYSIS RUNNING";
            }
            else if (data.status === "Completed") {
                statusIndicator.classList.add("completed");
                statusIndicator.textContent = "ANALYSIS COMPLETED";
            }
            else if (data.status === "Failed") {
                statusIndicator.classList.add("failed");
                statusIndicator.textContent = "ANALYSIS FAILED";
            }
            else {
                statusIndicator.classList.add("idle");
                statusIndicator.textContent = "IDLE";
            }

        } catch (error) {

            console.error("AI status update error:", error);

        }
    }

    updateAIStatus();

    setInterval(updateAIStatus, 3000);


});

document.addEventListener("DOMContentLoaded", function () {

    const ageElements = document.querySelectorAll(".incident-age[data-created]");

    function updateIncidentAges() {

        ageElements.forEach(element => {

            const createdDate = new Date(
                element.dataset.created.replace(" ", "T")
            );

            if (isNaN(createdDate.getTime())) {
                element.textContent = "Unknown";
                return;
            }

            const now = new Date();
            const difference = Math.max(0, now - createdDate);

            const totalMinutes = Math.floor(difference / 60000);
            const days = Math.floor(totalMinutes / 1440);
            const hours = Math.floor((totalMinutes % 1440) / 60);
            const minutes = totalMinutes % 60;

            if (days > 0) {
                element.textContent = `${days}d ${hours}h`;
            } else if (hours > 0) {
                element.textContent = `${hours}h ${minutes}m`;
            } else {
                element.textContent = `${minutes}m`;
            }

            element.classList.remove("age-warning", "age-critical");

            if (totalMinutes >= 1440) {
                element.classList.add("age-critical");
            } else if (totalMinutes >= 60) {
                element.classList.add("age-warning");
            }

        });

    }

    updateIncidentAges();
    setInterval(updateIncidentAges, 60000);

});

document.addEventListener("DOMContentLoaded", function () {
    const slaElements = document.querySelectorAll(".sla-indicator[data-created]");

    function updateSLA() {
        slaElements.forEach(element => {
            const createdDate = new Date(element.dataset.created.replace(" ", "T"));

            if (isNaN(createdDate.getTime())) {
                element.textContent = "Unknown";
                return;
            }

            const severity = element.dataset.severity.toUpperCase();

            let targetMinutes;

            if (severity === "HIGH") {
                targetMinutes = 60;
            } else if (severity === "MEDIUM") {
                targetMinutes = 480;
            } else if (severity === "LOW") {
                targetMinutes = 1440;
            } else {
                element.textContent = "N/A";
                return;
            }

            const elapsedMinutes = (new Date() - createdDate) / 60000;
            const remainingMinutes = targetMinutes - elapsedMinutes;

            element.classList.remove("sla-safe", "sla-warning", "sla-breached");

            if (remainingMinutes <= 0) {
                element.textContent = "Breached";
                element.classList.add("sla-breached");
            } else if (remainingMinutes <= 15) {
                element.textContent = `${Math.ceil(remainingMinutes)}m left`;
                element.classList.add("sla-warning");
            } else if (remainingMinutes < 60) {
                element.textContent = `${Math.ceil(remainingMinutes)}m left`;
                element.classList.add("sla-safe");
            } else {
                const hours = Math.floor(remainingMinutes / 60);
                const minutes = Math.ceil(remainingMinutes % 60);

                element.textContent = `${hours}h ${minutes}m left`;
                element.classList.add("sla-safe");
            }
        });
    }

    updateSLA();
    setInterval(updateSLA, 60000);
});

document.addEventListener("DOMContentLoaded", function () {

    const withinElement = document.getElementById("slaWithinCount");
    const breachedElement = document.getElementById("slaBreachedCount");
    const complianceElement = document.getElementById("slaComplianceRate");

    if (!withinElement || !breachedElement || !complianceElement) {
        return;
    }

    function updateSLAOverview() {

        const slaElements = document.querySelectorAll(".sla-indicator[data-created]");

        let withinSLA = 0;
        let breachedSLA = 0;

        slaElements.forEach(element => {

            const createdDate = new Date(element.dataset.created.replace(" ", "T"));

            if (isNaN(createdDate.getTime())) {
                return;
            }

            const severity = element.dataset.severity.toUpperCase();

            let targetMinutes;

            if (severity === "HIGH") {
                targetMinutes = 60;
            } else if (severity === "MEDIUM") {
                targetMinutes = 480;
            } else if (severity === "LOW") {
                targetMinutes = 1440;
            } else {
                return;
            }

            const elapsedMinutes = (new Date() - createdDate) / 60000;

            if (elapsedMinutes >= targetMinutes) {
                breachedSLA++;
            } else {
                withinSLA++;
            }
        });

        const totalActive = withinSLA + breachedSLA;

        const complianceRate = totalActive > 0
            ? ((withinSLA / totalActive) * 100).toFixed(1)
            : "0";

        withinElement.textContent = withinSLA;
        breachedElement.textContent = breachedSLA;
        complianceElement.textContent = complianceRate + "%";
    }

    updateSLAOverview();
    setInterval(updateSLAOverview, 60000);

});
document.addEventListener("DOMContentLoaded", function () {

    const incidentRows = document.querySelectorAll(".incident-row");

    function updateBreachAlerts() {

        incidentRows.forEach(row => {

            const slaElement = row.querySelector(".sla-indicator");

            if (!slaElement) return;

            const isBreached = slaElement.textContent.trim() === "Breached";

            row.classList.toggle("sla-breach-row", isBreached);
        });
    }

    updateBreachAlerts();
    setInterval(updateBreachAlerts, 60000);

});

document.addEventListener("DOMContentLoaded", function () {

    const escalationElements = document.querySelectorAll(".escalation-indicator[data-created]");

    function updateEscalations() {

        escalationElements.forEach(element => {

            const createdDate = new Date(element.dataset.created.replace(" ", "T"));

            if (isNaN(createdDate.getTime())) {
                element.textContent = "Unknown";
                return;
            }

            const elapsedMinutes = (new Date() - createdDate) / 60000;
            const targetMinutes = 60;

            element.classList.remove("escalated", "not-escalated");

            if (elapsedMinutes >= targetMinutes) {
                element.textContent = "ESCALATED";
                element.classList.add("escalated");
            } else {
                element.textContent = "NORMAL";
                element.classList.add("not-escalated");
            }
        });
    }

    updateEscalations();
    setInterval(updateEscalations, 60000);

});
