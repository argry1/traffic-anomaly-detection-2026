Chart.defaults.color = "#cccccc";
Chart.defaults.font.family = "Arial";

const protocolDataElement = document.getElementById("protocol-data");

if (protocolDataElement) {
    const protocolData = JSON.parse(protocolDataElement.textContent)
        .filter(item => String(item.protocol) !== "0");

    const protocolLabels = protocolData.map(item => item.protocol);
    const protocolTotals = protocolData.map(item => item.total);

    const chartElement = document.getElementById("protocolChart");

    if (chartElement && protocolData.length > 0) {
        new Chart(chartElement, {
            type: "bar",
            data: {
                labels: protocolLabels,
                datasets: [
                    {
                        label: "Всего соединений",
                        data: protocolTotals,
                        backgroundColor: "#536781"
                    }
                ]
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                scales: {
                    x: {
                        ticks: {
                            color: "#cccccc"
                        },
                        grid: {
                            color: "#333333"
                        }
                    },
                    y: {
                        beginAtZero: true,
                        ticks: {
                            precision: 0,
                            color: "#cccccc"
                        },
                        grid: {
                            color: "#333333"
                        }
                    }
                },
                plugins: {
                    legend: {
                        display: false
                    }
                }
            }
        });
    }
}

const uploadForm = document.getElementById("uploadForm");
const fileInput = document.getElementById("fileInput");
const submitButton = document.getElementById("submitButton");
const loadingBox = document.getElementById("loadingBox");

if (uploadForm && fileInput && submitButton && loadingBox) {
    uploadForm.addEventListener("submit", function(event) {
        if (!fileInput.files.length) {
            return;
        }

        loadingBox.classList.add("active");

        submitButton.disabled = true;
        submitButton.textContent = "АНАЛИЗ ВЫПОЛНЯЕТСЯ...";
    });
}
