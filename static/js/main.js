// Toast Notification Engine
function showToast(message, type = "info") {
    const container = document.getElementById("toast-container");
    if (!container) return;

    const toast = document.createElement("div");
    toast.className = `p-4 rounded-2xl shadow-2xl border text-xs font-medium backdrop-blur-xl flex items-center gap-3 transition-all duration-300 transform translate-y-4 opacity-0 pointer-events-auto max-w-sm`;
    
    let icon = "fa-info-circle";
    let bg = "bg-slate-900/90 border-slate-800 text-slate-200";
    if (type === "success") {
        icon = "fa-circle-check";
        bg = "bg-emerald-950/90 border-emerald-500/40 text-emerald-300";
    } else if (type === "error") {
        icon = "fa-triangle-exclamation";
        bg = "bg-rose-950/90 border-rose-500/40 text-rose-300";
    } else if (type === "warning") {
        icon = "fa-circle-exclamation";
        bg = "bg-amber-950/90 border-amber-500/40 text-amber-300";
    }

    toast.className += " " + bg;
    toast.innerHTML = `<i class="fa-solid ${icon} text-base shrink-0"></i><span>${escapeHtml(message)}</span>`;
    container.appendChild(toast);

    setTimeout(() => {
        toast.classList.remove("translate-y-4", "opacity-0");
    }, 10);

    setTimeout(() => {
        toast.classList.add("translate-y-4", "opacity-0");
        setTimeout(() => toast.remove(), 300);
    }, 4000);
}

function escapeHtml(str) {
    if (!str) return "";
    return String(str).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

async function logout() {
    try {
        await fetch("/api/auth/logout", { method: "POST" });
        window.location.href = "/";
    } catch (e) {
        window.location.href = "/";
    }
}
