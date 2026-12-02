let stream = null;
let video = null;
let canvas = null;
let ctx = null;
let currentChallenge = null;
let currentStepIdx = 0;
let isEvaluating = false;
let evalInterval = null;

function switchTab(tab) {
    const bioTab = document.getElementById("tab-bio");
    const pwdTab = document.getElementById("tab-pwd");
    const bioSec = document.getElementById("section-bio");
    const pwdSec = document.getElementById("section-pwd");

    if (tab === "bio") {
        bioTab.className = "flex-1 py-2.5 rounded-xl text-xs font-semibold transition duration-200 flex items-center justify-center gap-2 bg-cyan-500 text-black shadow";
        pwdTab.className = "flex-1 py-2.5 rounded-xl text-xs font-semibold text-slate-400 hover:text-white transition duration-200 flex items-center justify-center gap-2";
        bioSec.classList.remove("hidden");
        pwdSec.classList.add("hidden");
    } else {
        pwdTab.className = "flex-1 py-2.5 rounded-xl text-xs font-semibold transition duration-200 flex items-center justify-center gap-2 bg-cyan-500 text-black shadow";
        bioTab.className = "flex-1 py-2.5 rounded-xl text-xs font-semibold text-slate-400 hover:text-white transition duration-200 flex items-center justify-center gap-2";
        pwdSec.classList.remove("hidden");
        bioSec.classList.add("hidden");
        stopCamera();
    }
}

function updateStatus(label, sub, type = "info") {
    const statusDot = document.getElementById("status-dot");
    const statusLabel = document.getElementById("status-label");
    const statusSub = document.getElementById("status-sub");

    statusLabel.innerText = label;
    statusSub.innerText = sub;

    statusDot.className = "w-3 h-3 rounded-full transition-all duration-300";
    if (type === "success") {
        statusDot.className += " bg-emerald-400 shadow-lg shadow-emerald-400/50";
        statusLabel.className = "text-xs font-mono font-bold uppercase tracking-wider text-emerald-400";
    } else if (type === "error") {
        statusDot.className += " bg-rose-500 shadow-lg shadow-rose-500/50";
        statusLabel.className = "text-xs font-mono font-bold uppercase tracking-wider text-rose-400";
    } else if (type === "processing") {
        statusDot.className += " bg-cyan-400 animate-pulse shadow-lg shadow-cyan-400/50";
        statusLabel.className = "text-xs font-mono font-bold uppercase tracking-wider text-cyan-400";
    } else {
        statusDot.className += " bg-slate-600";
        statusLabel.className = "text-xs font-mono font-bold uppercase tracking-wider text-slate-300";
    }
}

async function startBiometricLogin() {
    const emailInput = document.getElementById("bio-email");
    const email = emailInput.value.trim();
    if (!email) {
        showToast("Please enter your registered email address.", "warning");
        emailInput.focus();
        return;
    }

    video = document.getElementById("webcam");
    canvas = document.getElementById("hud-canvas");
    ctx = canvas.getContext("2d");

    updateStatus("INITIALIZING CAMERA", "Requesting video permission...", "processing");

    try {
        stream = await navigator.mediaDevices.getUserMedia({
            video: { width: { ideal: 640 }, height: { ideal: 480 }, facingMode: "user" }
        });
        video.srcObject = stream;
        video.classList.remove("hidden");
        document.getElementById("camera-placeholder").classList.add("hidden");
        document.getElementById("scan-line").classList.remove("hidden");
        document.getElementById("scanner-corners").classList.remove("hidden");

        video.onloadedmetadata = () => {
            canvas.width = video.videoWidth;
            canvas.height = video.videoHeight;
        };

        // Initialize active liveness challenge session
        const challengeRes = await fetch("/api/biometric/liveness/start", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ email: email, purpose: "login" })
        });

        if (!challengeRes.ok) {
            throw new Error("Failed to initialize liveness challenge");
        }

        currentChallenge = await challengeRes.json();
        currentStepIdx = 0;

        document.getElementById("liveness-progress").classList.remove("hidden");
        document.getElementById("total-step-num").innerText = currentChallenge.total_steps;
        document.getElementById("btn-start-scanner").classList.add("hidden");

        showChallengeStep(currentStepIdx);

        // Start real-time evaluation loop (every 300ms)
        evalInterval = setInterval(evaluateCurrentFrame, 300);

    } catch (err) {
        console.error("Camera access error:", err);
        updateStatus("CAMERA ERROR", "Unable to access camera. Check device permissions.", "error");
        showToast("Could not access camera. Please allow permissions.", "error");
    }
}

function showChallengeStep(stepIdx) {
    if (!currentChallenge || stepIdx >= currentChallenge.steps.length) return;
    const step = currentChallenge.steps[stepIdx];
    const promptBox = document.getElementById("challenge-prompt");
    const promptText = document.getElementById("challenge-text");

    promptBox.classList.remove("hidden");
    promptText.innerHTML = `<i class="fa-solid ${step.icon} text-cyan-400"></i> <span>${step.prompt.toUpperCase()}</span>`;
    document.getElementById("current-step-num").innerText = stepIdx + 1;
    updateStatus("VERIFYING LIVENESS", step.prompt, "processing");
}

async function evaluateCurrentFrame() {
    if (isEvaluating || !video || video.readyState !== 4) return;
    isEvaluating = true;

    try {
        const frameBase64 = captureFrame();

        const res = await fetch("/api/biometric/liveness/evaluate", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                challenge_id: currentChallenge.challenge_id,
                current_step: currentStepIdx,
                frame_base64: frameBase64
            })
        });

        const result = await res.json();
        drawHUD(result);

        if (result.face_detected) {
            updateStatus("FACE DETECTED", result.feedback, "processing");
        }

        if (result.step_passed) {
            if (result.all_challenges_passed) {
                // All liveness steps passed! Move to Face Recognition stage.
                clearInterval(evalInterval);
                document.getElementById("challenge-prompt").classList.add("hidden");
                performFaceRecognitionMatch(frameBase64);
                return;
            } else if (result.next_step !== null) {
                currentStepIdx = result.next_step;
                showChallengeStep(currentStepIdx);
            }
        }
    } catch (e) {
        console.error("Evaluation error:", e);
    } finally {
        isEvaluating = false;
    }
}

function captureFrame() {
    const offscreen = document.createElement("canvas");
    offscreen.width = video.videoWidth || 640;
    offscreen.height = video.videoHeight || 480;
    const offCtx = offscreen.getContext("2d");
    offCtx.drawImage(video, 0, 0, offscreen.width, offscreen.height);
    return offscreen.toDataURL("image/jpeg", 0.85);
}

function drawHUD(detectionData) {
    if (!ctx || !canvas) return;
    ctx.clearRect(0, 0, canvas.width, canvas.height);

    if (detectionData.face_box) {
        const [x, y, w, h] = detectionData.face_box;

        // Draw bounding box
        ctx.strokeStyle = "#00f0ff";
        ctx.lineWidth = 2.5;
        ctx.strokeRect(x, y, w, h);

        // Draw HUD target corners
        const cornerLen = 15;
        ctx.strokeStyle = "#10b981";
        ctx.lineWidth = 4;

        // Top-left
        ctx.beginPath(); ctx.moveTo(x, y + cornerLen); ctx.lineTo(x, y); ctx.lineTo(x + cornerLen, y); ctx.stroke();
        // Top-right
        ctx.beginPath(); ctx.moveTo(x + w - cornerLen, y); ctx.lineTo(x + w, y); ctx.lineTo(x + w, y + cornerLen); ctx.stroke();
        // Bottom-left
        ctx.beginPath(); ctx.moveTo(x, y + h - cornerLen); ctx.lineTo(x, y + h); ctx.lineTo(x + cornerLen, y + h); ctx.stroke();
        // Bottom-right
        ctx.beginPath(); ctx.moveTo(x + w - cornerLen, y + h); ctx.lineTo(x + w, y + h); ctx.lineTo(x + w, y + h - cornerLen); ctx.stroke();
    }
}

async function performFaceRecognitionMatch(frameBase64) {
    updateStatus("ANALYZING FACE", "Extracting 128-d SFace CNN features...", "processing");
    await new Promise(r => setTimeout(r, 400)); // Smooth UI transition

    updateStatus("MATCHING IDENTITY", "Comparing identity against enrolled template...", "processing");

    const email = document.getElementById("bio-email").value.trim();

    try {
        const res = await fetch("/api/biometric/verify-login", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                challenge_id: currentChallenge.challenge_id,
                email: email,
                frame_base64: frameBase64
            })
        });

        const matchResult = await res.json();

        if (res.ok && matchResult.authenticated) {
            updateStatus("IDENTITY VERIFIED", `Match Confirmed (${matchResult.confidence_percentage}% confidence)`, "success");
            showToast("Identity verified successfully!", "success");
            stopCamera();

            setTimeout(() => {
                // Check if OAuth return_to flow exists
                const returnTo = document.getElementById("oauth-return-to").value;
                const clientId = document.getElementById("oauth-client-id").value;
                const redirectUri = document.getElementById("oauth-redirect-uri").value;
                const responseType = document.getElementById("oauth-response-type").value;
                const scope = document.getElementById("oauth-scope").value;
                const state = document.getElementById("oauth-state").value;
                const nonce = document.getElementById("oauth-nonce").value;
                const codeChallenge = document.getElementById("oauth-code-challenge").value;
                const codeChallengeMethod = document.getElementById("oauth-code-challenge-method").value;

                if (returnTo.startsWith("/") && !returnTo.startsWith("//") && !returnTo.includes("\\") && clientId) {
                    const params = new URLSearchParams({
                        client_id: clientId,
                        redirect_uri: redirectUri,
                        response_type: responseType,
                        scope
                    });
                    if (state) params.set("state", state);
                    if (nonce) params.set("nonce", nonce);
                    if (codeChallenge) params.set("code_challenge", codeChallenge);
                    if (codeChallengeMethod) params.set("code_challenge_method", codeChallengeMethod);
                    window.location.href = `${returnTo}?${params.toString()}`;
                } else {
                    window.location.href = "/dashboard";
                }
            }, 1000);

        } else {
            updateStatus("AUTHENTICATION FAILED", matchResult.message || "Face does not match enrolled identity.", "error");
            showToast("Face does not match registered biometric profile.", "error");
            document.getElementById("btn-start-scanner").classList.remove("hidden");
            document.getElementById("btn-start-scanner").innerText = "Try Biometric Scan Again";
            stopCamera();
        }

    } catch (err) {
        console.error("Match error:", err);
        updateStatus("AUTHENTICATION FAILED", "Network or server verification error.", "error");
        showToast("Verification failed. Please try again.", "error");
        document.getElementById("btn-start-scanner").classList.remove("hidden");
        stopCamera();
    }
}

function stopCamera() {
    if (evalInterval) {
        clearInterval(evalInterval);
        evalInterval = null;
    }
    if (stream) {
        stream.getTracks().forEach(track => track.stop());
        stream = null;
    }
    if (ctx && canvas) {
        ctx.clearRect(0, 0, canvas.width, canvas.height);
    }
    const scanLine = document.getElementById("scan-line");
    if (scanLine) scanLine.classList.add("hidden");
}

async function handlePasswordLogin(e) {
    e.preventDefault();
    const email = document.getElementById("pwd-email").value.trim();
    const password = document.getElementById("pwd-password").value;

    try {
        const res = await fetch("/api/auth/login-password", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ email, password })
        });
        const data = await res.json();
        if (res.ok) {
            showToast("Sign in successful!", "success");
            const returnTo = document.getElementById("oauth-return-to").value;
            const clientId = document.getElementById("oauth-client-id").value;
            const redirectUri = document.getElementById("oauth-redirect-uri").value;
            const responseType = document.getElementById("oauth-response-type").value;
            const scope = document.getElementById("oauth-scope").value;
            const state = document.getElementById("oauth-state").value;
            const nonce = document.getElementById("oauth-nonce").value;
            const codeChallenge = document.getElementById("oauth-code-challenge").value;
            const codeChallengeMethod = document.getElementById("oauth-code-challenge-method").value;

            if (returnTo.startsWith("/") && !returnTo.startsWith("//") && !returnTo.includes("\\") && clientId) {
                const params = new URLSearchParams({
                    client_id: clientId,
                    redirect_uri: redirectUri,
                    response_type: responseType,
                    scope
                });
                if (state) params.set("state", state);
                if (nonce) params.set("nonce", nonce);
                if (codeChallenge) params.set("code_challenge", codeChallenge);
                if (codeChallengeMethod) params.set("code_challenge_method", codeChallengeMethod);
                window.location.href = `${returnTo}?${params.toString()}`;
            } else {
                window.location.href = "/dashboard";
            }
        } else {
            showToast(data.detail || "Invalid credentials", "error");
        }
    } catch (err) {
        showToast("Login error", "error");
    }
}
