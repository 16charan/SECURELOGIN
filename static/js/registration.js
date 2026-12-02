let regStream = null;
let regVideo = null;
let regCanvas = null;
let regCtx = null;
let regChallenge = null;
let regStepIdx = 0;
let regEvalInterval = null;
let regTimeout = null;
let regEvaluationInFlight = false;
let capturedFrames = [];
let accountData = {};

function updateProgress(stepNum) {
    const pct = Math.round((stepNum / 7) * 100);
    document.getElementById("stepper-progress").style.width = pct + "%";
    document.querySelectorAll(".step-node").forEach(node => {
        const s = parseInt(node.getAttribute("data-step"));
        const circle = node.querySelector("div");
        if (s <= stepNum) {
            circle.className = "w-8 h-8 rounded-full bg-cyan-400 text-black font-bold text-xs flex items-center justify-center shadow-lg shadow-cyan-400/30";
        } else {
            circle.className = "w-8 h-8 rounded-full bg-slate-800 text-slate-400 font-bold text-xs flex items-center justify-center border border-slate-700";
        }
    });
}

function updateRegStatus(label, sub, type = "info") {
    const dot = document.getElementById("reg-status-dot");
    const lbl = document.getElementById("reg-status-label");
    const sb = document.getElementById("reg-status-sub");

    lbl.innerText = label;
    sb.innerText = sub;

    dot.className = "w-3 h-3 rounded-full transition-all duration-300";
    if (type === "success") {
        dot.className += " bg-emerald-400 shadow-lg shadow-emerald-400/50";
        lbl.className = "text-xs font-mono font-bold uppercase tracking-wider text-emerald-400";
    } else if (type === "error") {
        dot.className += " bg-rose-500 shadow-lg shadow-rose-500/50";
        lbl.className = "text-xs font-mono font-bold uppercase tracking-wider text-rose-400";
    } else {
        dot.className += " bg-cyan-400 animate-pulse shadow-lg shadow-cyan-400/50";
        lbl.className = "text-xs font-mono font-bold uppercase tracking-wider text-cyan-400";
    }
}

async function goToStep2() {
    const name = document.getElementById("reg-name").value.trim();
    const email = document.getElementById("reg-email").value.trim();
    const password = document.getElementById("reg-password").value;
    const selectedDemo = document.getElementById("selected-demo").value;

    if (!name || !email || !password || !selectedDemo) {
        showToast("Please complete all account fields.", "warning");
        return;
    }
    if (password.length < 8) {
        showToast("Password must be at least 8 characters.", "warning");
        return;
    }

    accountData = { full_name: name, email: email, password: password, selected_demo: selectedDemo };

    // Switch view to Camera Section
    document.getElementById("wizard-step-1").classList.add("hidden");
    document.getElementById("camera-section").classList.remove("hidden");
    updateProgress(2);

    regVideo = document.getElementById("reg-webcam");
    regCanvas = document.getElementById("reg-canvas");
    regCtx = regCanvas.getContext("2d");

    try {
        await startEnrollmentAttempt();
    } catch (err) {
        console.error(err);
        showEnrollmentRetry(err.message || "Could not start face enrollment.");
    }
}

async function startEnrollmentAttempt() {
    if (regEvalInterval) clearInterval(regEvalInterval);
    if (regTimeout) clearTimeout(regTimeout);
    regEvalInterval = null;
    regTimeout = null;
    regChallenge = null;
    regStepIdx = 0;
    capturedFrames = [];

    const retryButton = document.getElementById("reg-retry-button");
    retryButton.classList.add("hidden");
    retryButton.disabled = false;
    document.getElementById("sample-count-badge").classList.add("hidden");
    document.getElementById("reg-samples-captured").innerText = "0";
    document.getElementById("reg-challenge-prompt").classList.add("hidden");
    updateRegStatus("STEP 2: CAMERA SETUP", "Requesting camera permissions...", "processing");

    if (!regStream || !regStream.active) {
        regStream = await navigator.mediaDevices.getUserMedia({
            video: { width: { ideal: 640 }, height: { ideal: 480 }, facingMode: "user" }
        });
    }

    regVideo.onloadedmetadata = () => {
        regCanvas.width = regVideo.videoWidth;
        regCanvas.height = regVideo.videoHeight;
    };
    regVideo.srcObject = regStream;
    regVideo.classList.remove("hidden");
    document.getElementById("reg-placeholder").classList.add("hidden");
    document.getElementById("reg-scan-line").classList.remove("hidden");
    document.getElementById("reg-scanner-corners").classList.remove("hidden");
    await regVideo.play();
    if (regVideo.videoWidth && regVideo.videoHeight) {
        regCanvas.width = regVideo.videoWidth;
        regCanvas.height = regVideo.videoHeight;
    }

    const response = await fetch("/api/biometric/liveness/start", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: accountData.email, purpose: "enroll" })
    });
    const challenge = await response.json();
    if (!response.ok) {
        throw new Error(challenge.detail || "Could not start a new liveness check.");
    }

    regChallenge = challenge;
    updateProgress(3);
    updateRegStatus("STEP 3: FACE DETECTION", "Align your face in the center frame", "processing");
    regEvalInterval = setInterval(evaluateEnrollmentFrame, 350);
    regTimeout = setTimeout(
        () => showEnrollmentRetry("Face enrollment timed out. Please try again."),
        challenge.expires_in_seconds * 1000
    );
}

async function retryEnrollment() {
    const retryButton = document.getElementById("reg-retry-button");
    retryButton.disabled = true;
    updateRegStatus("RESTARTING ENROLLMENT", "Starting a fresh face check...", "processing");
    try {
        await startEnrollmentAttempt();
    } catch (err) {
        console.error(err);
        showEnrollmentRetry(err.message || "Could not restart face enrollment.");
    }
}

function showEnrollmentRetry(message) {
    if (regEvalInterval) clearInterval(regEvalInterval);
    if (regTimeout) clearTimeout(regTimeout);
    regEvalInterval = null;
    regTimeout = null;
    regChallenge = null;
    updateRegStatus("FACE REGISTRATION FAILED", message, "error");
    const retryButton = document.getElementById("reg-retry-button");
    retryButton.disabled = false;
    retryButton.classList.remove("hidden");
    showToast(message, "error");
}

async function evaluateEnrollmentFrame() {
    if (!regVideo || regVideo.readyState !== 4 || !regChallenge || regEvaluationInFlight) return;

    regEvaluationInFlight = true;
    const challengeId = regChallenge.challenge_id;
    try {
        const frameB64 = captureRegFrame();

        const res = await fetch("/api/biometric/liveness/evaluate", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                challenge_id: challengeId,
                current_step: regStepIdx,
                frame_base64: frameB64
            })
        });

        const result = await res.json();
        if (!regChallenge || challengeId !== regChallenge.challenge_id) return;
        if (!res.ok) {
            throw new Error(result.detail || "Could not evaluate the camera frame.");
        }
        drawRegHUD(result);

        if (result.face_detected) {
            updateProgress(4);
            const stepMeta = regChallenge.steps[regStepIdx];
            document.getElementById("reg-challenge-prompt").classList.remove("hidden");
            document.getElementById("reg-challenge-text").innerText = stepMeta.prompt.toUpperCase();
            updateRegStatus("STEP 4: LIVENESS VERIFICATION", result.feedback, "processing");
        } else {
            updateRegStatus("FACE NOT DETECTED", result.feedback, "error");
        }

        if (result.step_passed) {
            // Capture this valid frontal sample frame for enrollment
            capturedFrames.push(frameB64);
            document.getElementById("sample-count-badge").classList.remove("hidden");
            document.getElementById("reg-samples-captured").innerText = capturedFrames.length;

            updateProgress(5);
            updateRegStatus("STEP 5: CAPTURING SAMPLES", `Captured ${capturedFrames.length}/3 high-quality samples`, "success");

            if (result.all_challenges_passed && capturedFrames.length >= 2) {
                clearInterval(regEvalInterval);
                compileAndEnrollBiometrics();
                return;
            } else if (result.next_step !== null) {
                regStepIdx = result.next_step;
            }
        }

    } catch (e) {
        console.error(e);
        showEnrollmentRetry(e.message || "Could not read the camera frame.");
    } finally {
        regEvaluationInFlight = false;
    }
}

function captureRegFrame() {
    const offscreen = document.createElement("canvas");
    offscreen.width = regVideo.videoWidth || 640;
    offscreen.height = regVideo.videoHeight || 480;
    const offCtx = offscreen.getContext("2d");
    offCtx.drawImage(regVideo, 0, 0, offscreen.width, offscreen.height);
    return offscreen.toDataURL("image/jpeg", 0.90);
}

function drawRegHUD(data) {
    if (!regCtx || !regCanvas) return;
    regCtx.clearRect(0, 0, regCanvas.width, regCanvas.height);
    if (data.face_box) {
        const [x, y, w, h] = data.face_box;
        regCtx.strokeStyle = "#00f0ff";
        regCtx.lineWidth = 2.5;
        regCtx.strokeRect(x, y, w, h);
    }
}

async function compileAndEnrollBiometrics() {
    if (regTimeout) clearTimeout(regTimeout);
    regTimeout = null;
    updateProgress(6);
    updateRegStatus("STEP 6: COMPILING BIOMETRIC TEMPLATE", "Generating 128-d SFace CNN embedding...", "processing");

    // Add another fresh sample frame
    capturedFrames.push(captureRegFrame());

    try {
        const res = await fetch("/api/biometric/enroll", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                challenge_id: regChallenge.challenge_id,
                email: accountData.email,
                full_name: accountData.full_name,
                password: accountData.password,
                selected_demo: accountData.selected_demo,
                sample_frames: capturedFrames
            })
        });

        const data = await res.json();
        if (res.ok) {
            stopRegCamera();
            updateProgress(7);
            document.getElementById("camera-section").classList.add("hidden");
            document.getElementById("wizard-step-7").classList.remove("hidden");
            showToast("Biometric enrollment complete!", "success");
        } else {
            showEnrollmentRetry(data.detail || "Failed to process face samples.");
        }
    } catch (e) {
        console.error(e);
        showEnrollmentRetry(e.message || "Could not connect to the server.");
    }
}

function stopRegCamera() {
    if (regEvalInterval) clearInterval(regEvalInterval);
    if (regTimeout) clearTimeout(regTimeout);
    regEvalInterval = null;
    regTimeout = null;
    if (regStream) {
        regStream.getTracks().forEach(t => t.stop());
        regStream = null;
    }
}
