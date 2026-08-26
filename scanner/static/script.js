const scanBtn = document.getElementById("scanBtn");

const statusBox = document.getElementById("status");

const summary = document.getElementById("summary");

const findingsBox = document.getElementById("findings");


scanBtn.addEventListener("click", startScan);


async function startScan() {

    scanBtn.disabled = true;

    statusBox.innerText = "Starting scan...";

    summary.innerHTML = "";

    findingsBox.innerHTML = "";


    try {

        // Start scan
        const response = await fetch(
            "/scan/demo-repo",
            {
                method: "POST"
            }
        );


        const data = await response.json();

        console.log("Scan started:", data);


        if (!response.ok) {

            throw new Error(
                data.error || "Failed to start scan"
            );

        }


        const scanId = data.scanId;

        statusBox.innerText =
            "Scan started. Scan ID: " + scanId;


        // Wait for result
        await waitForScan(scanId);


    } catch (error) {

        console.error(error);

        statusBox.innerText =
            "Error: " + error.message;

    }


    scanBtn.disabled = false;
}


async function waitForScan(scanId) {

    statusBox.innerText =
        "Scanning repository...";


    while (true) {

        const response = await fetch(
            `/scan/${scanId}/status`
        );


        const statusData =
            await response.json();


        console.log(
            "Status:",
            statusData
        );


        if (statusData.status === "complete") {

            statusBox.innerText =
                "Scan completed!";

            await showResults(scanId);

            break;

        }


        if (statusData.status === "failed") {

            statusBox.innerText =
                "Scan failed.";

            await showResults(scanId);

            break;

        }


        await sleep(1000);
    }
}


async function showResults(scanId) {

    const response = await fetch(
        `/scan/${scanId}/findings`
    );


    const data = await response.json();


    console.log(
        "Scan results:",
        data
    );


    summary.innerHTML = `
        <p>
            <strong>Files scanned:</strong>
            ${data.filesScanned}
        </p>

        <p>
            <strong>Files skipped:</strong>
            ${data.filesSkipped.length}
        </p>

        <p>
            <strong>Findings:</strong>
            ${data.findings.length}
        </p>
    `;


    findingsBox.innerHTML = "";


    if (data.findings.length === 0) {

        findingsBox.innerHTML = `
            <div class="finding safe">
                <h3>✓ No crypto findings</h3>
                <p>
                    No matching cryptographic
                    patterns were detected.
                </p>
            </div>
        `;

        return;
    }


    data.findings.forEach(
        (finding) => {

            const div =
                document.createElement("div");


            div.className = "finding";


            div.innerHTML = `

                <h3>
                    ${finding.primitive}
                    <span class="badge">
                        ${finding.type}
                    </span>
                </h3>

                <p>
                    <strong>File:</strong>
                    ${finding.file}
                </p>

                <p>
                    <strong>Line:</strong>
                    ${finding.line}
                </p>

                <p>
                    <strong>Language:</strong>
                    ${finding.language}
                </p>

                <p>
                    <strong>Purpose:</strong>
                    ${finding.purpose}
                </p>

                <p>
                    <strong>Call:</strong>
                    <code>
                        ${finding.raw_call}
                    </code>
                </p>

                ${
                    finding.classically_broken
                    ?
                    `<p>
                        ⚠️
                        <strong>
                            Classically broken cryptography
                        </strong>
                    </p>`
                    :
                    ""
                }

            `;


            findingsBox.appendChild(div);

        }
    );
}


function sleep(ms) {

    return new Promise(
        resolve => setTimeout(resolve, ms)
    );

}