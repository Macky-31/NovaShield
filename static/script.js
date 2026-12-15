// ==========================================
// NOVASHIELD - MAIN JAVASCRIPT
// ==========================================

const fileTab =
    document.getElementById("fileTab");

const urlTab =
    document.getElementById("urlTab");

const fileScanner =
    document.getElementById("fileScanner");

const urlScanner =
    document.getElementById("urlScanner");

const fileInput =
    document.getElementById("fileInput");

const selectedFile =
    document.getElementById("selectedFile");

const dropZone =
    document.getElementById("dropZone");

const scanButton =
    document.getElementById("scanButton");

const urlInput =
    document.getElementById("urlInput");

const resultTitle =
    document.getElementById("resultTitle");

const resultText =
    document.getElementById("resultText");


// ==========================================
// START
// ==========================================

console.log(
    "NovaShield JavaScript loaded"
);


// ==========================================
// TAB SWITCHING
// ==========================================

if (fileTab && urlTab) {

    fileTab.addEventListener(
        "click",
        function () {

            fileTab.classList.add("active");

            urlTab.classList.remove("active");


            if (fileScanner) {

                fileScanner.classList.add(
                    "active"
                );

            }


            if (urlScanner) {

                urlScanner.classList.remove(
                    "active"
                );

            }

        }
    );


    urlTab.addEventListener(
        "click",
        function () {

            urlTab.classList.add("active");

            fileTab.classList.remove("active");


            if (urlScanner) {

                urlScanner.classList.add(
                    "active"
                );

            }


            if (fileScanner) {

                fileScanner.classList.remove(
                    "active"
                );

            }

        }
    );

}


// ==========================================
// FILE SELECT
// ==========================================

if (fileInput) {

    fileInput.addEventListener(
        "change",
        function () {

            if (
                !fileInput.files ||
                fileInput.files.length === 0
            ) {

                if (selectedFile) {

                    selectedFile.textContent =
                        "No file selected";

                }

                return;

            }


            const file =
                fileInput.files[0];


            if (selectedFile) {

                selectedFile.textContent =
                    "Selected: " + file.name;

            }


            if (resultTitle) {

                resultTitle.textContent =
                    "File Ready for Analysis";

            }


            if (resultText) {

                resultText.textContent =
                    "Click Analyze with NovaShield to begin.";

            }

        }
    );

}


// ==========================================
// DRAG & DROP
// ==========================================

if (dropZone) {

    dropZone.addEventListener(
        "dragover",
        function (event) {

            event.preventDefault();

            dropZone.style.borderColor =
                "#16c784";

        }
    );


    dropZone.addEventListener(
        "dragleave",
        function () {

            dropZone.style.borderColor =
                "#304359";

        }
    );


    dropZone.addEventListener(
        "drop",
        function (event) {

            event.preventDefault();

            dropZone.style.borderColor =
                "#304359";


            const files =
                event.dataTransfer.files;


            if (
                !files ||
                files.length === 0
            ) {

                return;

            }


            const file =
                files[0];


            try {

                const dataTransfer =
                    new DataTransfer();

                dataTransfer.items.add(
                    file
                );

                fileInput.files =
                    dataTransfer.files;

            }
            catch (error) {

                console.log(
                    "Could not assign dropped file."
                );

            }


            if (selectedFile) {

                selectedFile.textContent =
                    "Selected: " + file.name;

            }


            if (resultTitle) {

                resultTitle.textContent =
                    "File Ready for Analysis";

            }


            if (resultText) {

                resultText.textContent =
                    "Click Analyze with NovaShield to begin.";

            }

        }
    );

}


// ==========================================
// 4-COLOR SECURITY RISK
// ==========================================

function calculateRisk(
    malicious,
    suspicious
) {

    malicious =
        Number(malicious || 0);

    suspicious =
        Number(suspicious || 0);


    // --------------------------------------
    // CRITICAL
    // --------------------------------------

    if (malicious >= 3) {

        return {

            level: "CRITICAL",

            color: "red",

            icon: "●",

            message:
                "Strong malicious detection. This file should not be trusted."

        };

    }


    // --------------------------------------
    // HIGH RISK
    // --------------------------------------

    if (
        malicious > 0 ||
        suspicious >= 3
    ) {

        return {

            level: "HIGH RISK",

            color: "orange",

            icon: "●",

            message:
                "Multiple security indicators require caution."

        };

    }


    // --------------------------------------
    // LOW RISK
    // --------------------------------------

    if (suspicious > 0) {

        return {

            level: "LOW RISK",

            color: "yellow",

            icon: "●",

            message:
                "Suspicious activity was reported by security engines."

        };

    }


    // --------------------------------------
    // SAFE
    // --------------------------------------

    return {

        level: "SAFE",

        color: "green",

        icon: "●",

        message:
            "No malicious or suspicious detections were reported."

    };

}


// ==========================================
// DISPLAY FILE RESULT
// ==========================================

function displayFileResult(data) {

    if (
        !resultTitle ||
        !resultText
    ) {

        return;

    }


    const malicious =
        Number(data.malicious || 0);

    const suspicious =
        Number(data.suspicious || 0);

    const harmless =
        Number(data.harmless || 0);

    const undetected =
        Number(data.undetected || 0);

    const timeout =
        Number(data.timeout || 0);

    const failure =
        Number(data.failure || 0);

    const total =
        Number(data.total || 0);


    // ======================================
    // RISK
    // ======================================

    const risk =
        calculateRisk(
            malicious,
            suspicious
        );


    // ======================================
    // TITLE
    // ======================================

    resultTitle.textContent =
        data.verdict ||
        "UNKNOWN";


    // ======================================
    // RESULT HTML
    // ======================================

    let html = "";


    // ======================================
    // SECURITY RISK
    // ======================================

    html += `

        <div class="ns-risk-card ns-risk-${risk.color}">

            <div class="ns-risk-header">

                <div>

                    <div class="ns-risk-label">
                        SECURITY RISK
                    </div>

                    <div class="ns-risk-title">

                        <span class="ns-risk-dot">
                            ${risk.icon}
                        </span>

                        ${risk.level}

                    </div>

                </div>

                <div class="ns-risk-score">

                    ${malicious}

                    <span>/ ${total}</span>

                </div>

            </div>


            <div class="ns-risk-message">

                ${escapeHtml(
                    risk.message
                )}

            </div>

        </div>

    `;


    // ======================================
    // FILE INFORMATION
    // ======================================

    html += `

        <div class="ns-info-card">

            <div class="ns-info-row">

                <span class="ns-info-label">
                    FILE
                </span>

                <span class="ns-info-value">
                    ${escapeHtml(
                        data.filename || "Unknown"
                    )}
                </span>

            </div>


            <div class="ns-info-row">

                <span class="ns-info-label">
                    SIZE
                </span>

                <span class="ns-info-value">
                    ${formatBytes(
                        data.size || 0
                    )}
                </span>

            </div>


            <div class="ns-info-row ns-hash-row">

                <span class="ns-info-label">
                    SHA-256
                </span>

                <span class="ns-hash">

                    ${escapeHtml(
                        data.sha256 || ""
                    )}

                </span>

            </div>

        </div>

    `;


    // ======================================
    // DETECTION SUMMARY
    // ======================================

    html += `

        <div class="ns-detection-grid">

            <div class="ns-stat ns-stat-red">

                <span>
                    MALICIOUS
                </span>

                <strong>
                    ${malicious}
                </strong>

            </div>


            <div class="ns-stat ns-stat-yellow">

                <span>
                    SUSPICIOUS
                </span>

                <strong>
                    ${suspicious}
                </strong>

            </div>


            <div class="ns-stat ns-stat-green">

                <span>
                    HARMLESS
                </span>

                <strong>
                    ${harmless}
                </strong>

            </div>


            <div class="ns-stat ns-stat-gray">

                <span>
                    UNDETECTED
                </span>

                <strong>
                    ${undetected}
                </strong>

            </div>

        </div>

    `;


    // ======================================
    // VIRUSTOTAL
    // ======================================

    html += `

        <div class="ns-section">

            <div class="ns-section-title">

                VIRUSTOTAL ANALYSIS

            </div>


            <div class="ns-analysis-line">

                <span>
                    Detection
                </span>

                <strong>

                    ${malicious}

                    / ${total}

                </strong>

            </div>


            <div class="ns-analysis-line">

                <span>
                    Suspicious
                </span>

                <strong>
                    ${suspicious}
                </strong>

            </div>


            <div class="ns-analysis-line">

                <span>
                    Harmless
                </span>

                <strong>
                    ${harmless}
                </strong>

            </div>


            <div class="ns-analysis-line">

                <span>
                    Undetected
                </span>

                <strong>
                    ${undetected}
                </strong>

            </div>


            <div class="ns-analysis-line">

                <span>
                    Timeout
                </span>

                <strong>
                    ${timeout}
                </strong>

            </div>


            <div class="ns-analysis-line">

                <span>
                    Failure
                </span>

                <strong>
                    ${failure}
                </strong>

            </div>

        </div>

    `;


    // ======================================
    // ENGINE RESULTS
    // ======================================

    html += buildEngineTable(
        data.engines
    );


    // ======================================
    // BIG FINAL SECURITY VERDICT
    // Must appear AFTER the complete vendor list
    // ======================================

    const finalSubtitle =

        risk.level === "SAFE"

            ? "FILE APPEARS TO BE SAFE"

            : risk.level === "LOW RISK"

            ? "SUSPICIOUS ACTIVITY DETECTED"

            : risk.level === "HIGH RISK"

            ? "HIGH SECURITY RISK DETECTED"

            : "MALICIOUS FILE DETECTED";


    html += `

        <div class="ns-final-verdict ns-final-${risk.color}">

            <div class="ns-final-icon">
                ${risk.icon}
            </div>

            <div class="ns-final-title">
                ${escapeHtml(
                    risk.level
                )}
            </div>

            <div class="ns-final-subtitle">
                ${finalSubtitle}
            </div>

            <div class="ns-final-message">
                ${escapeHtml(
                    risk.message
                )}
            </div>

        </div>


        <div class="ns-footer-message">

            ${escapeHtml(
                risk.message
            )}

        </div>

    `;


    resultText.innerHTML =
        html;

}


// ==========================================
// DISPLAY URL RESULT
// ==========================================

function displayUrlResult(data) {

    if (
        !resultTitle ||
        !resultText
    ) {

        return;

    }


    const res =
        (data && typeof data.result === "object" && data.result !== null)
            ? data.result
            : (data || {});


    const malicious =
        Number(res.malicious ?? data.malicious ?? 0);

    const suspicious =
        Number(res.suspicious ?? data.suspicious ?? 0);

    const harmless =
        Number(res.harmless ?? data.harmless ?? 0);

    const undetected =
        Number(res.undetected ?? data.undetected ?? 0);

    const timeout =
        Number(res.timeout ?? data.timeout ?? 0);

    const failure =
        Number(res.failure ?? data.failure ?? 0);

    const computedTotal =
        malicious + suspicious + harmless + undetected + timeout + failure;

    const total =
        Number(res.total ?? data.total ?? computedTotal);


    const engines =
        res.engines ||
        data.engines ||
        (data.attributes && data.attributes.last_analysis_results) ||
        null;


    // ======================================
    // RISK & VERDICT
    // ======================================

    const risk =
        calculateRisk(
            malicious,
            suspicious
        );


    const urlRiskMessage =
        risk.level === "CRITICAL"
            ? "Strong malicious detection. This URL should not be visited or trusted."
            : risk.level === "HIGH RISK"
            ? "Multiple security indicators require caution before visiting this URL."
            : risk.level === "LOW RISK"
            ? "Suspicious activity was reported by security engines for this URL."
            : "No malicious or suspicious detections were reported.";


    let derivedVerdict =
        res.verdict ||
        data.verdict;

    if (!derivedVerdict) {

        if (res.status === "malicious" || risk.level === "CRITICAL") {

            derivedVerdict = "MALICIOUS THREAT DETECTED";

        }
        else if (res.status === "suspicious" || risk.level === "HIGH RISK" || risk.level === "LOW RISK") {

            derivedVerdict = "SUSPICIOUS URL";

        }
        else if (res.status === "no_detections" || risk.level === "SAFE") {

            derivedVerdict = "NO DETECTIONS";

        }
        else {

            derivedVerdict = "UNKNOWN";

        }

    }


    resultTitle.textContent =
        derivedVerdict;


    const scannedUrl =
        data.url ||
        res.url ||
        "";

    const analysisId =
        data.analysis_id ||
        res.analysis_id ||
        "";

    const statusLabel =
        res.status ||
        data.status ||
        "";


    // ======================================
    // RESULT HTML
    // ======================================

    let html = "";


    // ======================================
    // SECURITY RISK
    // ======================================

    html += `

        <div class="ns-risk-card ns-risk-${risk.color}">

            <div class="ns-risk-header">

                <div>

                    <div class="ns-risk-label">
                        SECURITY RISK
                    </div>

                    <div class="ns-risk-title">

                        <span class="ns-risk-dot">
                            ${risk.icon}
                        </span>

                        ${risk.level}

                    </div>

                </div>

                <div class="ns-risk-score">

                    ${malicious}

                    <span>/ ${total}</span>

                </div>

            </div>


            <div class="ns-risk-message">

                ${escapeHtml(
                    urlRiskMessage
                )}

            </div>

        </div>

    `;


    // ======================================
    // URL INFORMATION
    // ======================================

    html += `

        <div class="ns-info-card">

            <div class="ns-info-row ns-hash-row">

                <span class="ns-info-label">
                    URL
                </span>

                <span class="ns-hash">

                    ${escapeHtml(
                        scannedUrl
                    )}

                </span>

            </div>

    `;


    if (analysisId) {

        html += `

            <div class="ns-info-row ns-hash-row">

                <span class="ns-info-label">
                    ANALYSIS ID
                </span>

                <span class="ns-hash">

                    ${escapeHtml(
                        analysisId
                    )}

                </span>

            </div>

        `;

    }


    if (statusLabel) {

        html += `

            <div class="ns-info-row">

                <span class="ns-info-label">
                    STATUS
                </span>

                <span class="ns-info-value">

                    ${escapeHtml(
                        statusLabel
                    )}

                </span>

            </div>

        `;

    }


    html += `

        </div>

    `;


    // ======================================
    // DETECTION SUMMARY
    // ======================================

    html += `

        <div class="ns-detection-grid">

            <div class="ns-stat ns-stat-red">

                <span>
                    MALICIOUS
                </span>

                <strong>
                    ${malicious}
                </strong>

            </div>


            <div class="ns-stat ns-stat-yellow">

                <span>
                    SUSPICIOUS
                </span>

                <strong>
                    ${suspicious}
                </strong>

            </div>


            <div class="ns-stat ns-stat-green">

                <span>
                    HARMLESS
                </span>

                <strong>
                    ${harmless}
                </strong>

            </div>


            <div class="ns-stat ns-stat-gray">

                <span>
                    UNDETECTED
                </span>

                <strong>
                    ${undetected}
                </strong>

            </div>

        </div>

    `;


    // ======================================
    // VIRUSTOTAL
    // ======================================

    html += `

        <div class="ns-section">

            <div class="ns-section-title">

                VIRUSTOTAL ANALYSIS

            </div>


            <div class="ns-analysis-line">

                <span>
                    Detection
                </span>

                <strong>

                    ${malicious}

                    / ${total}

                </strong>

            </div>


            <div class="ns-analysis-line">

                <span>
                    Suspicious
                </span>

                <strong>
                    ${suspicious}
                </strong>

            </div>


            <div class="ns-analysis-line">

                <span>
                    Harmless
                </span>

                <strong>
                    ${harmless}
                </strong>

            </div>


            <div class="ns-analysis-line">

                <span>
                    Undetected
                </span>

                <strong>
                    ${undetected}
                </strong>

            </div>


            <div class="ns-analysis-line">

                <span>
                    Timeout
                </span>

                <strong>
                    ${timeout}
                </strong>

            </div>


            <div class="ns-analysis-line">

                <span>
                    Failure
                </span>

                <strong>
                    ${failure}
                </strong>

            </div>

        </div>

    `;


    // ======================================
    // ENGINE RESULTS
    // ======================================

    html += buildEngineTable(
        engines
    );


    // ======================================
    // BIG FINAL SECURITY VERDICT
    // Must appear AFTER the complete vendor list
    // ======================================

    const finalSubtitle =

        risk.level === "SAFE"

            ? "URL APPEARS TO BE SAFE"

            : risk.level === "LOW RISK"

            ? "SUSPICIOUS ACTIVITY DETECTED"

            : risk.level === "HIGH RISK"

            ? "HIGH SECURITY RISK DETECTED"

            : "MALICIOUS URL DETECTED";


    html += `

        <div class="ns-final-verdict ns-final-${risk.color}">

            <div class="ns-final-icon">
                ${risk.icon}
            </div>

            <div class="ns-final-title">
                ${escapeHtml(
                    risk.level
                )}
            </div>

            <div class="ns-final-subtitle">
                ${finalSubtitle}
            </div>

            <div class="ns-final-message">
                ${escapeHtml(
                    urlRiskMessage
                )}
            </div>

        </div>


        <div class="ns-footer-message">

            ${escapeHtml(
                urlRiskMessage
            )}

        </div>

    `;


    resultText.innerHTML =
        html;

}


// ==========================================
// BUILD ENGINE TABLE
// Two-column VirusTotal-style vendor output
// ==========================================

function buildEngineTable(
    engines
) {

    let html = `

        <div class="ns-vendor-section">

            <div class="ns-section-title">
                SECURITY VENDORS' ANALYSIS
            </div>

            <div class="ns-vendor-table">

                <div class="ns-vendor-header-row">

                    <div class="ns-vendor-header-cell">
                        SECURITY VENDOR
                    </div>

                    <div class="ns-vendor-header-cell">
                        DETECTION
                    </div>

                    <div class="ns-vendor-header-cell">
                        SECURITY VENDOR
                    </div>

                    <div class="ns-vendor-header-cell">
                        DETECTION
                    </div>

                </div>

    `;

    if (
        !engines ||
        typeof engines !== "object"
    ) {

        html += `

            <div class="ns-vendor-empty">

                Individual vendor results are not available for this scan.

            </div>

        `;

        html += `
            </div>
        </div>
        `;

        return html;
    }

    const keys =
        Object.keys(engines);

    if (keys.length === 0) {

        html += `

            <div class="ns-vendor-empty">

                No individual vendor results were returned by VirusTotal.

            </div>

        `;

        html += `
            </div>
        </div>
        `;

        return html;
    }

    // Sort alphabetically like the VirusTotal-style result shown by the user.
    keys.sort(
        function (a, b) {

            const nameA =
                (
                    engines[a] &&
                    engines[a].engine_name
                ) ||
                a;

            const nameB =
                (
                    engines[b] &&
                    engines[b].engine_name
                ) ||
                b;

            return nameA.localeCompare(
                nameB
            );
        }
    );

    function makeVendorCell(
        key
    ) {

        const engine =
            engines[key] || {};

        const name =
            engine.engine_name ||
            key;

        const category =
            String(
                engine.category ||
                "undetected"
            ).toLowerCase();

        const result =
            engine.result;

        let cssClass =
            "ns-engine-clean";

        let icon =
            "✓";

        let text =
            "Undetected";

        // -------------------------------
        // MALICIOUS
        // -------------------------------

        if (
            category === "malicious"
        ) {

            cssClass =
                "ns-engine-malicious";

            icon =
                "✕";

            text =
                result ||
                "Malicious";
        }

        // -------------------------------
        // SUSPICIOUS
        // -------------------------------

        else if (
            category === "suspicious"
        ) {

            cssClass =
                "ns-engine-suspicious";

            icon =
                "!";

            text =
                result ||
                "Suspicious";
        }

        // -------------------------------
        // TIMEOUT
        // -------------------------------

        else if (
            category === "timeout" ||
            category === "confirmed-timeout"
        ) {

            cssClass =
                "ns-engine-timeout";

            icon =
                "○";

            text =
                "Timeout";
        }

        // -------------------------------
        // FAILURE
        // -------------------------------

        else if (
            category === "failure"
        ) {

            cssClass =
                "ns-engine-failure";

            icon =
                "!";

            text =
                "Failure";
        }

        // -------------------------------
        // TYPE UNSUPPORTED
        // -------------------------------
        // User requested that this should NOT show:
        // "– Type unsupported"
        //
        // It is therefore displayed as a neutral
        // Undetected entry in the UI.

        else {

            cssClass =
                "ns-engine-clean";

            icon =
                "✓";

            text =
                "Undetected";
        }

        return {

            name:
                escapeHtml(name),

            cssClass:
                cssClass,

            icon:
                icon,

            text:
                escapeHtml(text)
        };
    }

    // Split the vendors into two vertical columns.
    const midpoint =
        Math.ceil(
            keys.length / 2
        );

    const left =
        keys.slice(
            0,
            midpoint
        );

    const right =
        keys.slice(
            midpoint
        );

    const rows =
        Math.max(
            left.length,
            right.length
        );

    for (
        let i = 0;
        i < rows;
        i++
    ) {

        const leftKey =
            left[i];

        const rightKey =
            right[i];

        const leftVendor =
            leftKey
                ? makeVendorCell(leftKey)
                : null;

        const rightVendor =
            rightKey
                ? makeVendorCell(rightKey)
                : null;

        html += `

            <div class="ns-vendor-row">

                <div class="ns-vendor-name">
                    ${
                        leftVendor
                            ? leftVendor.name
                            : ""
                    }
                </div>

                <div class="ns-vendor-result ${
                    leftVendor
                        ? leftVendor.cssClass
                        : ""
                }">

                    ${
                        leftVendor
                            ? `
                                <span class="ns-engine-icon">
                                    ${leftVendor.icon}
                                </span>

                                <span>
                                    ${leftVendor.text}
                                </span>
                              `
                            : ""
                    }

                </div>


                <div class="ns-vendor-name">
                    ${
                        rightVendor
                            ? rightVendor.name
                            : ""
                    }
                </div>

                <div class="ns-vendor-result ${
                    rightVendor
                        ? rightVendor.cssClass
                        : ""
                }">

                    ${
                        rightVendor
                            ? `
                                <span class="ns-engine-icon">
                                    ${rightVendor.icon}
                                </span>

                                <span>
                                    ${rightVendor.text}
                                </span>
                              `
                            : ""
                    }

                </div>

            </div>

        `;
    }

    html += `

            </div>

        </div>

    `;

    return html;
}


// ==========================================
// SCAN BUTTON
// ==========================================

if (scanButton) {

    scanButton.addEventListener(
        "click",
        async function () {

            // ======================================
            // FILE SCAN
            // ======================================

            if (
                fileTab &&
                fileTab.classList.contains(
                    "active"
                )
            ) {

                if (
                    !fileInput ||
                    !fileInput.files ||
                    fileInput.files.length === 0
                ) {

                    resultTitle.textContent =
                        "NO FILE SELECTED";


                    resultText.textContent =
                        "Please choose a file before scanning.";

                    return;

                }


                const file =
                    fileInput.files[0];


                const maxSize =
                    32 * 1024 * 1024;


                if (
                    file.size >
                    maxSize
                ) {

                    resultTitle.textContent =
                        "FILE TOO LARGE";


                    resultText.textContent =
                        "Please select a file smaller than 32 MB.";

                    return;

                }


                const formData =
                    new FormData();


                formData.append(
                    "file",
                    file
                );


                resultTitle.textContent =
                    "SCANNING...";


                resultText.innerHTML =
                    "NovaShield is calculating the SHA-256 fingerprint and checking VirusTotal.<br><br>Please wait...";


                scanButton.disabled =
                    true;


                scanButton.style.opacity =
                    "0.6";


                try {

                    const response =
                        await fetch(
                            "/scan-file",
                            {
                                method:
                                    "POST",

                                body:
                                    formData
                            }
                        );


                    let data;


                    try {

                        data =
                            await response.json();

                    }
                    catch (error) {

                        throw new Error(
                            "Server returned an invalid response."
                        );

                    }


                    console.log(
                        "NovaShield result:",
                        data
                    );


                    if (
                        !response.ok ||
                        !data.success
                    ) {

                        resultTitle.textContent =
                            "SCAN ERROR";


                        resultText.textContent =
                            data.error ||
                            "NovaShield could not complete the scan.";

                        return;

                    }


                    // ==================================
                    // PENDING
                    // ==================================

                    if (
                        data.pending
                    ) {

                        resultTitle.textContent =
                            "ANALYSIS IN PROGRESS";


                        resultText.innerHTML = `

                            <strong>
                                File:
                            </strong>

                            ${escapeHtml(
                                data.filename
                            )}

                            <br><br>

                            <strong>
                                SHA-256:
                            </strong>

                            <span class="hash-value">

                                ${escapeHtml(
                                    data.sha256
                                )}

                            </span>

                            <br><br>

                            VirusTotal is still analyzing
                            this file.

                            <br><br>

                            Please wait and scan again.

                        `;


                        return;

                    }


                    // ==================================
                    // FINAL RESULT
                    // ==================================

                    displayFileResult(
                        data
                    );

                }
                catch (error) {

                    console.error(
                        "NovaShield scan error:",
                        error
                    );


                    resultTitle.textContent =
                        "CONNECTION ERROR";


                    resultText.innerHTML = `

                        NovaShield could not communicate
                        with the server.

                        <br><br>

                        <small>

                            ${escapeHtml(
                                error.message
                            )}

                        </small>

                    `;

                }
                finally {

                    scanButton.disabled =
                        false;

                    scanButton.style.opacity =
                        "1";

                }


                return;

            }


// ======================================
// URL SCAN
// ======================================

const url = urlInput ? urlInput.value.trim() : "";

if (!url) {
    resultTitle.textContent = "NO URL ENTERED";
    resultText.textContent = "Please enter a URL before scanning.";
    return;
}

// Automatically add HTTPS if missing
const normalizedUrl = /^https?:\/\//i.test(url)
    ? url
    : "https://" + url;

let validUrl = false;

try {
    const parsed = new URL(normalizedUrl);

    validUrl =
        (parsed.protocol === "http:" ||
         parsed.protocol === "https:") &&
        !!parsed.hostname &&
        parsed.hostname.includes(".");
} catch (error) {
    validUrl = false;
}

if (!validUrl) {
    resultTitle.textContent = "INVALID URL";
    resultText.textContent = "Please enter a valid website URL.";
    return;
}

resultTitle.textContent = "SCANNING URL...";
resultText.textContent =
    "Submitting URL and retrieving VirusTotal security analysis. Please wait.";

scanButton.disabled = true;
scanButton.style.opacity = "0.6";

try {
    const response = await fetch("/scan-url", {
        method: "POST",
        headers: {
            "Content-Type": "application/json"
        },
        body: JSON.stringify({
            url: normalizedUrl
        })
    });

    const data = await response.json();

    if (!response.ok || !data.success) {
        resultTitle.textContent = "URL SCAN ERROR";
        resultText.textContent =
            data.error || "URL scan failed.";
        return;
    }

    const result = data.result || {};

    if (result.status === "pending") {
        resultTitle.textContent = "ANALYSIS PENDING";
        resultText.innerHTML = `
            <strong>URL:</strong>
            <span class="hash-value">
                ${escapeHtml(data.url || normalizedUrl)}
            </span>

            <br><br>

            <strong>Analysis ID:</strong>
            <span class="hash-value">
                ${escapeHtml(data.analysis_id || "")}
            </span>

            <br><br>

            VirusTotal is still processing this URL. Please check again later.
        `;
        return;
    }

    displayUrlResult(data);

}
catch (error) {

    console.error("NovaShield URL error:", error);

    resultTitle.textContent = "CONNECTION ERROR";

    resultText.textContent =
        "NovaShield could not communicate with the server.";

}
finally {

    scanButton.disabled = false;
    scanButton.style.opacity = "1";

}

// ==========================================
// CLOSE SCAN BUTTON EVENT
// ==========================================

        }
    );

}

// ==========================================
// FORMAT FILE SIZE
// ==========================================

function formatBytes(bytes) {

    if (
        bytes === 0 ||
        bytes === undefined ||
        bytes === null
    ) {

        return "0 Bytes";

    }


    const units = [
        "Bytes",
        "KB",
        "MB",
        "GB"
    ];


    const index =
        Math.floor(
            Math.log(bytes) /
            Math.log(1024)
        );


    return (

        parseFloat(

            (
                bytes /
                Math.pow(
                    1024,
                    index
                )

            ).toFixed(2)

        )

        +

        " "

        +

        units[index]

    );

}


// ==========================================
// ESCAPE HTML
// ==========================================

function escapeHtml(value) {
    if (value === undefined || value === null) {
        return "";
    }

    return String(value)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}


//RUN FLASK SERVER
