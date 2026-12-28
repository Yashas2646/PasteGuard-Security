
const $ = id => document.getElementById(id);

const input = $("inputText");
const output = $("cleanText");

let scans = 0;
let threats = 0;

try {
    scans = Number(localStorage.getItem("scans")) || 0;
    threats = Number(localStorage.getItem("threats")) || 0;
} catch {}

$("scanCount").textContent = scans;
$("threatCount").textContent = threats;

const rules = [
    {
        name: "Zero-width characters",
        regex: /[\u200B-\u200D\u2060\uFEFF]/gu,
        score: 20,
        description: "Invisible characters detected."
    },
    {
        name: "Bidirectional text controls",
        regex: /[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/gu,
        score: 35,
        description: "Characters that can alter displayed text direction."
    },
    {
        name: "Hidden control characters",
        regex: /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/gu,
        score: 25,
        description: "Non-printable control characters detected."
    },
    {
        name: "Unusual whitespace",
        regex: /[\u00A0\u2000-\u200A\u202F\u3000]/gu,
        score: 10,
        description: "Non-standard whitespace detected."
    },
    {
        name: "Soft hyphen",
        regex: /\u00AD/gu,
        score: 15,
        description: "A potentially invisible hyphen detected."
    },
    {
        name: "Punycode domain",
        regex: /xn--[a-z0-9-]+/gi,
        score: 20,
        description: "Internationalized domain requires manual verification."
    },
    {
        name: "Unencrypted URL",
        regex: /http:\/\//gi,
        score: 10,
        description: "HTTP does not encrypt the connection."
    },
    {
        name: "IP address URL",
        regex: /https?:\/\/(?:\d{1,3}\.){3}\d{1,3}/gi,
        score: 20,
        description: "URL uses an IP address instead of a domain."
    },
    {
        name: "Mixed-script word",
        regex: /(?=[\p{L}\p{N}]*[a-z])(?=[\p{L}\p{N}]*[\p{Script=Cyrillic}\p{Script=Greek}])[\p{L}\p{N}]+/giu,
        score: 30,
        description: "Possible Unicode lookalike characters."
    }
];

function scanText() {
    const text = input.value;

    if (!text.trim()) {
        alert("Please enter some text to scan.");
        return;
    }

    let score = 0;
    let detected = 0;

    $("threatList").replaceChildren();

    rules.forEach(rule => {
        const matches = text.match(rule.regex);

        if (matches) {
            detected += matches.length;
            score += rule.score;

            const item = document.createElement("div");
            item.className = "threat-item";

            const title = document.createElement("strong");
            title.textContent =
                rule.name + " (" + matches.length + ")";

            const description = document.createElement("p");
            description.textContent = rule.description;

            const details = document.createElement("p");
            details.textContent = "Code points: " +
                [...new Set(matches.flatMap(m =>
                    Array.from(m).map(c =>
                        "U+" + c.codePointAt(0)
                        .toString(16)
                        .toUpperCase()
                        .padStart(4, "0")
                    )
                ))].slice(0, 20).join(", ");

            item.append(title, description, details);
            $("threatList").appendChild(item);
        }
    });

    score = Math.min(score, 100);

    scans++;
    threats += detected;

    try {
        localStorage.setItem("scans", scans);
        localStorage.setItem("threats", threats);
    } catch {}

    $("scanCount").textContent = scans;
    $("threatCount").textContent = threats;
    $("riskScore").textContent = score + "%";
    $("riskBar").style.width = score + "%";

    const status = $("resultStatus");

    if (score === 0) {
        status.textContent = "✓ No suspicious patterns detected";
        status.className = "result-status safe";
        $("riskBar").style.background = "#35ed9b";
        $("threatList").textContent =
            "No matching threats found by the current rules.";
    } else if (score < 50) {
        status.textContent = "⚠ CAUTION — Review detected patterns";
        status.className = "result-status warning";
        $("riskBar").style.background = "#ffbd59";
    } else {
        status.textContent = "⚠ HIGH RISK — Inspect before using";
        status.className = "result-status danger";
        $("riskBar").style.background = "#ff5263";
    }

    output.value = text
        .replace(/[\u200B-\u200D\u2060\uFEFF]/gu, "")
        .replace(/[\u061C\u200E\u200F\u202A-\u202E\u2066-\u2069]/gu, "")
        .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/gu, "")
        .replace(/\u00AD/gu, "")
        .replace(/[\u00A0\u2000-\u200A\u202F\u3000]/gu, " ");
}

function updateCount() {
    $("charCount").textContent =
        Array.from(input.value).length + " characters";
}

$("scanBtn").addEventListener("click", scanText);

input.addEventListener("input", updateCount);

$("clearBtn").addEventListener("click", () => {
    input.value = "";
    output.value = "";

    $("charCount").textContent = "0 characters";
    $("riskScore").textContent = "0%";
    $("riskBar").style.width = "0%";

    $("resultStatus").textContent = "Awaiting scan...";
    $("resultStatus").className = "result-status";
    $("threatList").textContent = "No analysis performed yet.";
});

$("demoBtn").addEventListener("click", () => {
    input.value =
        "http://pay\u200Bpal.example\n" +
        "Suspicious\u202E text\n" +
        "p\u0430ypal.example\n" +
        "Hidden\u00ADcharacter";

    updateCount();
    scanText();
});

$("copyBtn").addEventListener("click", async () => {
    if (!output.value) {
        alert("Scan some text first.");
        return;
    }

    try {
        await navigator.clipboard.writeText(output.value);

        $("copyBtn").textContent = "Copied!";

        setTimeout(() => {
            $("copyBtn").textContent = "Copy Text";
        }, 2000);
    } catch {
        output.select();
        alert("Press Command + C to copy the selected text.");
    }
});
