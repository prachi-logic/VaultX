/**
 * VaultX - Dashboard Module
 * Real-time cybersecurity analytics:
 * - 6 KPI Security Dashboard (Shared, Downloads, Active, Revoked, Expired, Unread Alerts)
 * - Live Notifications Panel with Bell Badge, Mark Read, Auto-Polling & Browser Notifications
 * - One-Time Download & Password Protection status badges
 * - Smart Security Score, Emergency Revocation, Activity Timeline & Threat Alerts
 */

import { formatBytes, formatTime, formatRelativeTime, formatCountdown, showToast, copyText } from "./sharing.js";

// DOM References
const fileList = document.querySelector("#file-list");
const logList = document.querySelector("#log-list");
const totalFilesEl = document.querySelector("#stat-total-files");
const activeFilesEl = document.querySelector("#stat-active-files");
const totalDownloadsEl = document.querySelector("#stat-total-downloads");
const revokedLinksEl = document.querySelector("#stat-revoked-links");
const expiredLinksEl = document.querySelector("#stat-expired-links");
const unreadNotifsStatEl = document.querySelector("#stat-unread-notifications");
const totalSizeEl = document.querySelector("#stat-total-size");
const searchInput = document.querySelector("#dashboard-search");
const filterPills = document.querySelectorAll(".filter-pill");
const refreshBtn = document.querySelector("#refreshDashboardBtn");
const healthBadgeEl = document.querySelector("#system-health-badge");

// Notifications DOM References
const notifBellBtn = document.querySelector("#notifBellBtn");
const notifUnreadBadge = document.querySelector("#notifUnreadBadge");
const notifPanel = document.querySelector("#notifPanel");
const notifPanelCountBadge = document.querySelector("#notifPanelCountBadge");
const notifList = document.querySelector("#notifList");
const markAllReadBtn = document.querySelector("#markAllReadBtn");
const closeNotifPanelBtn = document.querySelector("#closeNotifPanelBtn");
const enableBrowserAlertsBtn = document.querySelector("#enableBrowserAlertsBtn");
const browserNotifStatusNote = document.querySelector("#browserNotifStatusNote");
const unreadNotifStatCard = document.querySelector("#unreadNotifStatCard");

// Security Score DOM References
const scoreValEl = document.querySelector("#security-score-val");
const scoreGradeBadge = document.querySelector("#score-grade-badge");
const scoreCircle = document.querySelector("#scoreCircle");
const scoreStatusDot = document.querySelector("#scoreStatusDot");
const scoreStatusTitle = document.querySelector("#security-score-status");
const scoreDescEl = document.querySelector("#security-score-desc");
const scoreGradeChip = document.querySelector("#scoreGradeChip");
const threatCountChip = document.querySelector("#threatCountChip");
const securityChecksList = document.querySelector("#security-checks-list");
const recalculateScoreBtn = document.querySelector("#recalculateScoreBtn");

// Threat Alerts DOM References
const threatAlertsFeed = document.querySelector("#security-alerts-feed");
const threatsCountBadge = document.querySelector("#threats-count-badge");

// Revoke Modal DOM References
const revokeModal = document.querySelector("#revokeModal");
const revokeModalClose = document.querySelector("#revokeModalClose");
const revokeCancelBtn = document.querySelector("#revokeCancelBtn");
const revokeConfirmBtn = document.querySelector("#revokeConfirmBtn");
const revokeTargetFilename = document.querySelector("#revokeTargetFilename");

// Timeline filter buttons
const timelinePills = document.querySelectorAll(".timeline-pill");

// State
let cachedFiles = [];
let cachedLogs = [];
let cachedNotifications = [];
let currentFilter = "all";
let currentTimelineFilter = "all";
let currentSearch = "";
let countdownTimer = null;
let pollingTimer = null;
let pendingRevokeFile = null;
let highestNotifIdSeen = null;
let isLoadingDashboard = false;

function escapeHtml(str) {
    return String(str || "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
}

function getCsrfToken() {
    return document.querySelector('meta[name="csrf-token"]')?.getAttribute("content") || "";
}

function getStorageKey() {
    const uid = document.querySelector('meta[name="vaultx-user-id"]')?.getAttribute("content") || "anon";
    return `vaultx_user_files_${uid}`;
}

function getStoredKey(fileId) {
    try {
        const stored = JSON.parse(localStorage.getItem(getStorageKey()) || "[]");
        const found = stored.find(f => f.id === fileId);
        return found ? found.key : null;
    } catch (e) {
        return null;
    }
}

function removeStoredKey(fileId) {
    try {
        const keyName = getStorageKey();
        const stored = JSON.parse(localStorage.getItem(keyName) || "[]");
        const updated = stored.filter(f => f.id !== fileId);
        localStorage.setItem(keyName, JSON.stringify(updated));
    } catch (e) {}
}

function getFileIcon(filename) {
    const ext = (filename.split(".").pop() || "").toLowerCase();
    if (["png", "jpg", "jpeg", "gif", "webp", "svg", "bmp"].includes(ext)) return "🖼️";
    if (["mp4", "webm", "mkv", "mov", "avi"].includes(ext)) return "🎬";
    if (["mp3", "wav", "ogg", "m4a", "flac"].includes(ext)) return "🎵";
    if (["pdf"].includes(ext)) return "📕";
    if (["zip", "tar", "gz", "7z", "rar"].includes(ext)) return "📦";
    if (["js", "py", "html", "css", "json", "ts", "cpp", "c", "java", "sql"].includes(ext)) return "💻";
    if (["txt", "md", "csv", "log"].includes(ext)) return "📝";
    return "📄";
}

// -----------------------------------------------------------------------------
// BROWSER NOTIFICATIONS & LIVE NOTIFICATIONS PANEL
// -----------------------------------------------------------------------------
function syncBrowserNotificationUi() {
    if (!enableBrowserAlertsBtn) return;
    if (!("Notification" in window)) {
        enableBrowserAlertsBtn.textContent = "🖥️ Browser Alerts Unsupported";
        enableBrowserAlertsBtn.disabled = true;
        if (browserNotifStatusNote) {
            browserNotifStatusNote.textContent = "Browser notifications are not supported in this browser. In-app live polling remains active.";
        }
        return;
    }

    if (Notification.permission === "granted") {
        enableBrowserAlertsBtn.textContent = "✓ Browser Alerts Enabled";
        enableBrowserAlertsBtn.classList.add("btn-notif-granted");
        if (browserNotifStatusNote) {
            browserNotifStatusNote.textContent = "Browser desktop alerts enabled. Notifications are delivered in real time while the dashboard tab/browser is open.";
        }
    } else if (Notification.permission === "denied") {
        enableBrowserAlertsBtn.textContent = "🚫 Browser Alerts Blocked";
        if (browserNotifStatusNote) {
            browserNotifStatusNote.textContent = "Browser notifications were blocked in browser settings. In-app live notifications continue updating automatically.";
        }
    } else {
        enableBrowserAlertsBtn.textContent = "🖥️ Enable Browser Alerts";
    }
}

async function requestBrowserNotifications() {
    if (!("Notification" in window)) {
        showToast("Browser notifications are not supported in this browser.", "warning");
        return;
    }
    try {
        const perm = await Notification.requestPermission();
        syncBrowserNotificationUi();
        if (perm === "granted") {
            showToast("Browser desktop notifications enabled!", "success");
            new Notification("VaultX Security Alerts Active", {
                body: "You will receive live alerts for downloads, failed passwords, and threats while VaultX is open."
            });
        } else {
            showToast("Browser notification permission not granted.", "info");
        }
    } catch (e) {
        showToast("Could not request browser notification permission.", "warning");
    }
}

function getNotifMeta(eventType) {
    switch (eventType) {
        case "file_downloaded":
            return { label: "FILE DOWNLOADED", icon: "⬇️", badgeClass: "badge-event-download" };
        case "link_opened":
            return { label: "LINK OPENED", icon: "👁️", badgeClass: "badge-event-view" };
        case "incorrect_password":
            return { label: "WRONG PASSWORD", icon: "🔑", badgeClass: "badge-event-threat" };
        case "link_revoked":
            return { label: "LINK REVOKED", icon: "🚫", badgeClass: "badge-event-revoke" };
        case "file_expired":
            return { label: "FILE EXPIRED", icon: "⏳", badgeClass: "badge-event-expiry" };
        case "suspicious_access":
            return { label: "SUSPICIOUS ACCESS", icon: "🚨", badgeClass: "badge-event-threat" };
        default:
            return { label: (eventType || "EVENT").toUpperCase(), icon: "🔔", badgeClass: "badge-event-default" };
    }
}

function dispatchLiveAlertsForNewNotifications(notifications) {
    if (!notifications || notifications.length === 0) return;
    const maxId = Math.max(...notifications.map(n => n.id));

    if (highestNotifIdSeen === null) {
        highestNotifIdSeen = maxId;
        return;
    }

    const freshUnread = notifications.filter(n => n.id > highestNotifIdSeen && n.is_read === 0);
    highestNotifIdSeen = Math.max(highestNotifIdSeen, maxId);

    if (freshUnread.length === 0) return;

    freshUnread.slice(0, 3).forEach(n => {
        const toastType = (n.severity === "danger") ? "error" : (n.severity === "warning" ? "warning" : (n.severity === "success" ? "success" : "info"));
        showToast(`${n.status_label}: ${n.filename}`, toastType, 4500);

        if ("Notification" in window && Notification.permission === "granted") {
            try {
                new Notification(`VaultX: ${n.status_label}`, {
                    body: `${n.filename} — ${n.message}`
                });
            } catch (e) {}
        }
    });
}

function renderNotifications(notifications, unreadCount) {
    if (notifUnreadBadge) {
        notifUnreadBadge.textContent = unreadCount > 99 ? "99+" : String(unreadCount);
        notifUnreadBadge.style.display = unreadCount > 0 ? "inline-flex" : "none";
    }
    if (notifBellBtn) {
        notifBellBtn.classList.toggle("has-unread", unreadCount > 0);
    }
    if (notifPanelCountBadge) {
        notifPanelCountBadge.textContent = `${unreadCount} Unread`;
        notifPanelCountBadge.className = unreadCount > 0 ? "section-badge badge-danger" : "section-badge badge-active";
    }
    if (unreadNotifsStatEl) {
        unreadNotifsStatEl.textContent = unreadCount;
    }

    if (!notifList) return;
    notifList.replaceChildren();

    if (!notifications || notifications.length === 0) {
        notifList.innerHTML = `
            <div class="empty-state" style="padding: 20px;">
                <p class="text-muted">No security notifications recorded yet. Events appear here in real time.</p>
            </div>
        `;
        return;
    }

    notifications.forEach(n => {
        const meta = getNotifMeta(n.event_type);
        const item = document.createElement("div");
        item.className = `notif-item ${n.is_read ? "notif-read" : "notif-unread"} severity-${n.severity || "info"}`;

        item.innerHTML = `
            <div class="notif-item-main">
                <div class="notif-item-top">
                    <span class="badge ${meta.badgeClass}">${meta.icon} ${meta.label}</span>
                    <strong class="notif-filename">${escapeHtml(n.filename)}</strong>
                    <span class="notif-status-pill">${escapeHtml(n.status_label)}</span>
                    ${!n.is_read ? '<span class="notif-new-dot" title="Unread">●</span>' : ""}
                </div>
                <p class="notif-item-msg">${escapeHtml(n.message)}</p>
                <div class="notif-item-meta">
                    <span>🕒 ${formatTime(n.created_at)} (${formatRelativeTime(n.created_at)})</span>
                </div>
            </div>
            <div class="notif-item-actions">
                ${
                    !n.is_read
                        ? `<button type="button" class="btn-ghost-sm mark-read-btn" data-id="${n.id}">✓ Mark Read</button>`
                        : `<span class="read-label text-muted">Read</span>`
                }
            </div>
        `;

        const markBtn = item.querySelector(".mark-read-btn");
        if (markBtn) {
            markBtn.addEventListener("click", async () => {
                await markNotificationRead(n.id);
            });
        }

        notifList.appendChild(item);
    });
}

async function markNotificationRead(notifId) {
    try {
        const res = await fetch(`/api/notifications/${notifId}/read`, {
            method: "POST",
            headers: { "X-CSRF-Token": getCsrfToken() }
        });
        if (res.ok) {
            await loadDashboard(true);
        }
    } catch (e) {
        showToast("Failed to mark notification as read", "error");
    }
}

async function markAllNotificationsRead() {
    try {
        const res = await fetch("/api/notifications/read-all", {
            method: "POST",
            headers: { "X-CSRF-Token": getCsrfToken() }
        });
        if (res.ok) {
            showToast("All notifications marked as read", "success");
            await loadDashboard(true);
        }
    } catch (e) {
        showToast("Failed to mark notifications as read", "error");
    }
}

function toggleNotifPanel(forceOpen = null) {
    if (!notifPanel || !notifBellBtn) return;
    const isVisible = notifPanel.style.display !== "none";
    const nextOpen = forceOpen !== null ? forceOpen : !isVisible;
    notifPanel.style.display = nextOpen ? "block" : "none";
    notifBellBtn.setAttribute("aria-expanded", nextOpen ? "true" : "false");
    if (nextOpen) {
        notifPanel.scrollIntoView({ behavior: "smooth", block: "nearest" });
    }
}

// -----------------------------------------------------------------------------
// 1. SMART SECURITY SCORE RENDERING
// -----------------------------------------------------------------------------
function renderSecurityScore(scoreData) {
    if (!scoreData) return;

    const total = scoreData.total_score || 0;
    const max = scoreData.max_score || 100;
    const pct = Math.round((total / max) * 100);
    const grade = scoreData.grade || "A";
    const status = scoreData.status || "SECURE";
    const activeThreats = scoreData.active_threats || 0;

    if (scoreValEl) scoreValEl.textContent = pct;

    if (scoreGradeBadge) {
        scoreGradeBadge.innerHTML = `GRADE ${grade} &middot; ${status}`;
        scoreGradeBadge.className = pct >= 85 ? "section-badge badge-active" : (pct >= 70 ? "section-badge badge-warning" : "section-badge badge-danger");
    }

    if (scoreGradeChip) scoreGradeChip.textContent = `GRADE: ${grade}`;
    if (threatCountChip) {
        threatCountChip.textContent = activeThreats === 0 ? "0 Active Threats" : `⚠️ ${activeThreats} Active Alert${activeThreats > 1 ? "s" : ""}`;
        threatCountChip.style.borderColor = activeThreats > 0 ? "var(--danger)" : "var(--border-medium)";
        threatCountChip.style.color = activeThreats > 0 ? "var(--danger)" : "var(--text-secondary)";
    }

    if (scoreStatusTitle) {
        scoreStatusTitle.textContent = `${status} POSTURE (${pct}/100)`;
        scoreStatusTitle.style.color = pct >= 85 ? "var(--safe)" : (pct >= 70 ? "var(--amber)" : "var(--danger)");
    }

    if (scoreStatusDot) {
        scoreStatusDot.className = pct >= 85 ? "score-status-indicator pulse-dot-green" : (pct >= 70 ? "score-status-indicator pulse-dot-amber" : "score-status-indicator pulse-dot-danger");
    }

    if (scoreCircle) {
        const strokeColor = pct >= 85 ? "var(--purple-primary)" : (pct >= 70 ? "var(--amber)" : "var(--danger)");
        scoreCircle.style.borderColor = strokeColor;
        scoreCircle.style.boxShadow = `0 0 25px ${strokeColor}44`;
    }

    if (scoreDescEl) {
        if (activeThreats > 0) {
            scoreDescEl.textContent = `Score dynamically penalized: ${activeThreats} suspicious activity anomalies detected in the 30-minute threat window. Review alerts below.`;
        } else {
            scoreDescEl.textContent = `Optimal posture: All 5 cryptographic and architectural integrity controls passed with zero active threat anomalies.`;
        }
    }

    if (securityChecksList && scoreData.checks) {
        securityChecksList.replaceChildren();

        scoreData.checks.forEach(check => {
            const row = document.createElement("div");
            row.className = `check-card ${check.passed ? "check-passed" : "check-failed"}`;

            row.innerHTML = `
                <div class="check-header">
                    <div class="check-title-wrap">
                        <span class="check-icon">${check.passed ? "✓" : "⚠️"}</span>
                        <strong>${escapeHtml(check.name)}</strong>
                    </div>
                    <span class="check-score-pill ${check.passed ? "pill-safe" : "pill-danger"}">
                        ${check.score}/${check.max} pts
                    </span>
                </div>
                <p class="check-desc text-muted">${escapeHtml(check.description)}</p>
            `;

            securityChecksList.appendChild(row);
        });
    }
}

// -----------------------------------------------------------------------------
// 2. SUSPICIOUS ACTIVITY ALERTS RENDERING
// -----------------------------------------------------------------------------
function renderThreatAlerts(alerts) {
    if (!threatAlertsFeed) return;
    threatAlertsFeed.replaceChildren();

    const count = (alerts && alerts.length) || 0;
    if (threatsCountBadge) {
        if (count === 0) {
            threatsCountBadge.textContent = "0 Active Warnings";
            threatsCountBadge.className = "section-badge badge-neutral";
        } else {
            threatsCountBadge.textContent = `🚨 ${count} Active Warning${count > 1 ? "s" : ""}`;
            threatsCountBadge.className = "section-badge badge-danger";
        }
    }

    if (!alerts || alerts.length === 0) {
        threatAlertsFeed.innerHTML = `
            <div class="threat-normal-banner">
                <span class="shield-icon">🛡️</span>
                <div>
                    <strong>All Systems Secure &mdash; Threat Level: NORMAL</strong>
                    <p class="text-muted">Zero repeated failed access attempts, revoked link probing, or ID scanning detected in the active 30-minute window.</p>
                </div>
            </div>
        `;
        return;
    }

    alerts.forEach(alert => {
        const card = document.createElement("div");
        card.className = `threat-alert-card severity-${alert.severity || "high"}`;

        const isRevokedProbing = alert.type === "revoked_file_probing";
        const fileMatch = cachedFiles.find(f => f.id === alert.file_id && f.status === "active");

        card.innerHTML = `
            <div class="threat-alert-top">
                <div class="threat-title-wrap">
                    <span class="threat-warning-icon">⚠️</span>
                    <div>
                        <div class="threat-badge-row">
                            <span class="threat-severity-pill severity-${alert.severity || "high"}">
                                ${alert.severity === "critical" ? "CRITICAL ALERT" : "SUSPICIOUS ACTIVITY"}
                            </span>
                            <span class="threat-time text-muted">Detected ${formatRelativeTime(alert.last_attempt)}</span>
                        </div>
                        <h4 class="threat-title">${escapeHtml(alert.title)}</h4>
                    </div>
                </div>
                <div class="threat-fail-badge">
                    <strong>${alert.fail_count}</strong>
                    <span>FAILED ATTEMPTS</span>
                </div>
            </div>

            <p class="threat-message">${escapeHtml(alert.message)}</p>

            <div class="threat-meta-row">
                <span class="threat-target">
                    Target File: <code>${escapeHtml(alert.file_id)}</code> ${alert.filename ? `(${escapeHtml(alert.filename)})` : ""}
                </span>
                <span class="threat-recommendation text-muted">
                    Recommendation: ${escapeHtml(alert.recommendation)}
                </span>
            </div>

            ${
                (!isRevokedProbing && fileMatch) ? `
                <div class="threat-action-row">
                    <button type="button" class="primary-btn btn-sm btn-danger-sm threat-revoke-btn" data-id="${escapeHtml(alert.file_id)}" data-filename="${escapeHtml(alert.filename || fileMatch.filename)}">
                        🚨 Execute Emergency Revoke on this File
                    </button>
                </div>
                ` : ""
            }
        `;

        const alertRevokeBtn = card.querySelector(".threat-revoke-btn");
        if (alertRevokeBtn) {
            alertRevokeBtn.addEventListener("click", () => {
                const fid = alertRevokeBtn.getAttribute("data-id");
                const fname = alertRevokeBtn.getAttribute("data-filename");
                openRevokeModal(fid, fname);
            });
        }

        threatAlertsFeed.appendChild(card);
    });
}

// -----------------------------------------------------------------------------
// 3. EMERGENCY REVOKE MODAL & HANDLERS
// -----------------------------------------------------------------------------
function openRevokeModal(fileId, filename) {
    if (!revokeModal) return;
    pendingRevokeFile = { id: fileId, filename: filename };

    if (revokeTargetFilename) {
        revokeTargetFilename.textContent = `"${filename}" (ID: ${fileId})`;
    }
    revokeModal.classList.add("modal-active");
}

function closeRevokeModal() {
    if (!revokeModal) return;
    revokeModal.classList.remove("modal-active");
    pendingRevokeFile = null;
    if (revokeConfirmBtn) {
        revokeConfirmBtn.disabled = false;
        revokeConfirmBtn.innerHTML = "🗑️ Confirm Emergency Revoke";
    }
}

if (revokeModalClose) revokeModalClose.addEventListener("click", closeRevokeModal);
if (revokeCancelBtn) revokeCancelBtn.addEventListener("click", closeRevokeModal);
if (revokeModal) {
    revokeModal.addEventListener("click", (e) => {
        if (e.target === revokeModal) closeRevokeModal();
    });
}

if (revokeConfirmBtn) {
    revokeConfirmBtn.addEventListener("click", async () => {
        if (!pendingRevokeFile) return;
        const { id, filename } = pendingRevokeFile;

        try {
            revokeConfirmBtn.disabled = true;
            revokeConfirmBtn.innerHTML = "Unlinking disk ciphertext & revoking...";

            const res = await fetch(`/api/files/${encodeURIComponent(id)}/revoke`, {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    "X-CSRF-Token": getCsrfToken()
                }
            });

            const result = await res.json();

            if (res.ok) {
                removeStoredKey(id);
                showToast(`Access permanently revoked for "${filename}". Ciphertext purged from disk.`, "success");
                closeRevokeModal();
                await loadDashboard(true);
            } else {
                showToast(result.error || "Failed to execute emergency revocation", "error");
                revokeConfirmBtn.disabled = false;
                revokeConfirmBtn.innerHTML = "🗑️ Confirm Emergency Revoke";
            }
        } catch (err) {
            console.error("Revoke request error:", err);
            showToast("Server error during emergency revocation", "error");
            revokeConfirmBtn.disabled = false;
            revokeConfirmBtn.innerHTML = "🗑️ Confirm Emergency Revoke";
        }
    });
}

// -----------------------------------------------------------------------------
// 4. FILE CARD CREATION
// -----------------------------------------------------------------------------
function createFileCard(file) {
    const card = document.createElement("article");
    card.className = `dashboard-card file-card-item status-${file.status || "active"}`;

    const now = Math.floor(Date.now() / 1000);
    const isRevoked = file.status === "revoked" || file.is_revoked;
    const isDownloadedDeactivated = file.status === "downloaded" || file.is_deactivated;
    const isExpired = file.status === "expired" || (!isRevoked && !isDownloadedDeactivated && (file.expired || file.expires_at <= now));
    const key = getStoredKey(file.id);
    const fullShareLink = (key && !isRevoked && !isDownloadedDeactivated) ? `${window.location.origin}/f/${file.id}#${key}` : null;
    const icon = getFileIcon(file.filename);

    const remainingSecs = file.expires_at - now;
    let countdownDisplay = "";
    if (isRevoked) {
        countdownDisplay = `<span class="badge badge-revoked">🚫 Revoked</span>`;
    } else if (isDownloadedDeactivated) {
        countdownDisplay = `<span class="badge badge-onetime-done">✅ Downloaded &mdash; Deactivated</span>`;
    } else if (isExpired) {
        countdownDisplay = `<span class="badge badge-expired">● Expired</span>`;
    } else {
        const cd = formatCountdown(remainingSecs);
        countdownDisplay = `
            <span class="badge badge-active countdown-live" data-expires="${file.expires_at}">
                <span class="pulse-dot-green"></span>
                ⏳ ${cd.text} left
            </span>
        `;
    }

    const securityBadges = [];
    if (file.one_time_download) {
        securityBadges.push(`<span class="mini-sec-pill pill-onetime">⚡ One-Time</span>`);
    }
    if (file.password_protected) {
        securityBadges.push(`<span class="mini-sec-pill pill-password">🔑 Password</span>`);
    }

    card.innerHTML = `
        <div class="file-card-header">
            <div class="file-card-title">
                <span class="file-icon">${icon}</span>
                <div class="file-title-wrap">
                    <div class="file-name-row">
                        <h3 class="file-name" title="${escapeHtml(file.filename)}">${escapeHtml(file.filename)}</h3>
                        ${securityBadges.join("")}
                    </div>
                    <code class="file-id">ID: ${escapeHtml(file.id)}</code>
                </div>
            </div>
            <div class="file-card-badge-wrap">
                ${countdownDisplay}
            </div>
        </div>

        <div class="file-meta-grid">
            <div class="meta-item">
                <span class="meta-label">Payload Size</span>
                <strong>${formatBytes(file.size)}</strong>
            </div>
            <div class="meta-item">
                <span class="meta-label">Uploaded</span>
                <span>${formatTime(file.created_at)}</span>
            </div>
            <div class="meta-item">
                <span class="meta-label">${isDownloadedDeactivated ? "Downloaded At" : (isRevoked ? "Revoked At" : "Expires")}</span>
                <span>${isDownloadedDeactivated && file.downloaded_at ? formatTime(file.downloaded_at) : (isRevoked && file.revoked_at ? formatTime(file.revoked_at) : formatTime(file.expires_at))}</span>
            </div>
            <div class="meta-item">
                <span class="meta-label">Decryptions</span>
                <strong class="text-cyan">${file.downloads}</strong>
            </div>
        </div>

        <div class="file-card-actions">
            ${
                fullShareLink ? `
                <button type="button" class="btn btn-secondary btn-sm copy-link-btn" data-link="${escapeHtml(fullShareLink)}">
                    📋 Copy Link
                </button>
                <a href="${escapeHtml(fullShareLink)}" target="_blank" class="btn btn-secondary btn-sm">
                    👁️ Test Decrypt ↗
                </a>
                ` : `
                <div class="zero-knowledge-pill" title="Key stored in browser RAM only. Server holds ciphertext only.">
                    ${isRevoked ? "🗑️ Ciphertext Purged" : (isDownloadedDeactivated ? "🔒 Single-Use Link Deactivated" : "🛡️ Zero-Knowledge Protected")}
                </div>
                `
            }
            ${
                !isRevoked ? `
                <button type="button" class="btn btn-danger btn-sm revoke-btn" data-id="${escapeHtml(file.id)}" data-filename="${escapeHtml(file.filename)}">
                    🗑️ Revoke Access
                </button>
                ` : ""
            }
        </div>
    `;

    const revokeBtn = card.querySelector(".revoke-btn");
    if (revokeBtn) {
        revokeBtn.addEventListener("click", () => {
            openRevokeModal(file.id, file.filename);
        });
    }

    const copyBtn = card.querySelector(".copy-link-btn");
    if (copyBtn) {
        copyBtn.addEventListener("click", async () => {
            const link = copyBtn.getAttribute("data-link");
            const success = await copyText(link);
            if (success) {
                const prev = copyBtn.innerHTML;
                copyBtn.innerHTML = "✓ Link Copied!";
                showToast("Secure sharing link copied to clipboard!", "success");
                setTimeout(() => copyBtn.innerHTML = prev, 2000);
            }
        });
    }

    return card;
}

// -----------------------------------------------------------------------------
// 5. RENDER FILES LIST
// -----------------------------------------------------------------------------
function renderFilesList() {
    if (!fileList) return;
    fileList.replaceChildren();

    const filtered = cachedFiles.filter(f => {
        const status = f.status || "active";
        if (currentFilter === "active" && status !== "active") return false;
        if (currentFilter === "downloaded" && status !== "downloaded") return false;
        if (currentFilter === "expired" && status !== "expired") return false;
        if (currentFilter === "revoked" && status !== "revoked") return false;

        if (currentSearch) {
            const q = currentSearch.toLowerCase();
            const matchName = (f.filename || "").toLowerCase().includes(q);
            const matchId = (f.id || "").toLowerCase().includes(q);
            if (!matchName && !matchId) return false;
        }
        return true;
    });

    if (filtered.length === 0) {
        fileList.innerHTML = `
            <div class="empty-state">
                <div class="empty-icon">📂</div>
                <h3>${currentSearch ? "No matching files found" : "No files in vault for this filter"}</h3>
                <p>${currentSearch ? "Try searching for a different keyword or file ID." : "Upload a file with client-side encryption to get started."}</p>
                ${!currentSearch ? '<a href="/upload" class="primary-btn" style="margin-top: 15px;">Upload a File ↗</a>' : ""}
            </div>
        `;
        return;
    }

    for (const file of filtered) {
        fileList.append(createFileCard(file));
    }
}

// -----------------------------------------------------------------------------
// 6. LIVE EXPIRY COUNTDOWN TICKER
// -----------------------------------------------------------------------------
function startDashboardCountdownTick() {
    if (countdownTimer) clearInterval(countdownTimer);
    countdownTimer = setInterval(() => {
        const liveBadges = document.querySelectorAll(".countdown-live");
        const now = Math.floor(Date.now() / 1000);

        liveBadges.forEach(badge => {
            const expires = parseInt(badge.getAttribute("data-expires"), 10);
            const remaining = expires - now;
            if (remaining <= 0) {
                badge.className = "badge badge-expired";
                badge.innerHTML = "● Expired";
            } else {
                const cd = formatCountdown(remaining);
                badge.innerHTML = `<span class="pulse-dot-green"></span> ⏳ ${cd.text} left`;
            }
        });
    }, 1000);
}

// -----------------------------------------------------------------------------
// 7. ACTIVITY TIMELINE RENDERING
// -----------------------------------------------------------------------------
function renderActivityTimeline() {
    if (!logList) return;
    logList.replaceChildren();

    const filteredLogs = cachedLogs.filter(log => {
        if (currentTimelineFilter === "all") return true;
        if (currentTimelineFilter === "upload" && log.event === "upload") return true;
        if (currentTimelineFilter === "download" && (log.event === "download" || log.event === "link_deactivated")) return true;
        if (currentTimelineFilter === "view" && (log.event === "view" || log.event === "password_verified")) return true;
        if (currentTimelineFilter === "revoke" && log.event === "revoke") return true;
        if (currentTimelineFilter === "threat" && (log.event === "failed_attempt" || log.event === "failed_password" || log.event === "expiry")) return true;
        return false;
    });

    if (filteredLogs.length === 0) {
        logList.innerHTML = `
            <div class="empty-state">
                <p class="text-muted">No timeline activity matches filter "${escapeHtml(currentTimelineFilter)}".</p>
            </div>
        `;
        return;
    }

    for (const log of filteredLogs) {
        const row = document.createElement("div");
        row.className = "log-item";

        let eventBadgeClass = "badge-event-default";
        let eventIcon = "◈";
        let eventLabel = (log.event || "event").toUpperCase();
        let eventDetail = "";

        if (log.event === "upload") {
            eventBadgeClass = "badge-event-upload";
            eventIcon = "↑";
            eventDetail = "Encrypted ciphertext sealed & uploaded to server";
        } else if (log.event === "view") {
            eventBadgeClass = "badge-event-view";
            eventIcon = "👁️";
            eventDetail = "Sharing link opened; metadata verified";
        } else if (log.event === "ciphertext_fetch") {
            eventBadgeClass = "badge-event-view";
            eventIcon = "📦";
            eventLabel = "CIPHERTEXT FETCHED";
            eventDetail = "Encrypted payload transferred for client-side decryption";
        } else if (log.event === "password_verified") {
            eventBadgeClass = "badge-event-upload";
            eventIcon = "🔑";
            eventLabel = "PASSWORD VERIFIED";
            eventDetail = "Recipient passed PBKDF2 zero-knowledge verification";
        } else if (log.event === "download") {
            eventBadgeClass = "badge-event-download";
            eventIcon = "⬇️";
            eventLabel = "DOWNLOAD CONFIRMED";
            eventDetail = "Client-side AES-256-GCM decryption & download confirmed";
        } else if (log.event === "link_deactivated") {
            eventBadgeClass = "badge-event-revoke";
            eventIcon = "✅";
            eventLabel = "LINK DEACTIVATED";
            eventDetail = "One-Time Download completed; sharing link deactivated & purged";
        } else if (log.event === "revoke") {
            eventBadgeClass = "badge-event-revoke";
            eventIcon = "🗑️";
            eventLabel = "REVOKED";
            eventDetail = "Emergency revocation executed; disk ciphertext purged";
        } else if (log.event === "expiry") {
            eventBadgeClass = "badge-event-expiry";
            eventIcon = "⏳";
            eventLabel = "EXPIRED";
            eventDetail = "Link TTL elapsed; file expired";
        } else if (log.event === "failed_password") {
            eventBadgeClass = "badge-event-threat";
            eventIcon = "🔑";
            eventLabel = "WRONG PASSWORD";
            eventDetail = "Incorrect password attempt blocked on backend";
        } else if (log.event === "failed_attempt") {
            eventBadgeClass = "badge-event-threat";
            eventIcon = "⚠️";
            eventLabel = "FAILED ATTEMPT";
            eventDetail = "Blocked access attempt (invalid/revoked/deactivated link or failed key)";
        }

        row.innerHTML = `
            <div class="log-event-main">
                <div class="log-badge-row">
                    <span class="badge ${eventBadgeClass}">${eventIcon} ${eventLabel}</span>
                    <strong class="log-filename" title="${escapeHtml(log.filename || log.file_id)}">${escapeHtml(log.filename || "Payload")}</strong>
                </div>
                <p class="log-desc text-muted">${eventDetail}</p>
                <code class="log-file-id" title="${escapeHtml(log.file_id)}">ID: ${escapeHtml((log.file_id || "").slice(0, 14))}...</code>
            </div>
            <div class="log-time-wrap">
                <span class="log-rel-time">${formatRelativeTime(log.created_at)}</span>
                <span class="log-timestamp">${formatTime(log.created_at)}</span>
            </div>
        `;
        logList.append(row);
    }
}

// -----------------------------------------------------------------------------
// 8. SYSTEM HEALTH CHECK
// -----------------------------------------------------------------------------
async function checkSystemHealth() {
    if (!healthBadgeEl) return;
    try {
        const res = await fetch("/api/health");
        const health = await res.json();
        if (health.status === "healthy") {
            healthBadgeEl.innerHTML = `
                <span class="health-status-dot online"></span>
                <span>SQLite WAL Online &middot; <strong>${health.file_count}</strong> Active Vaults</span>
            `;
        } else {
            healthBadgeEl.innerHTML = `
                <span class="health-status-dot offline"></span>
                <span>Database Degraded</span>
            `;
        }
    } catch (e) {
        healthBadgeEl.innerHTML = `
            <span class="health-status-dot offline"></span>
            <span>Server Offline</span>
        `;
    }
}

// -----------------------------------------------------------------------------
// 9. MASTER LOAD DASHBOARD FUNCTION & AUTO-POLLING
// -----------------------------------------------------------------------------
export async function loadDashboard(isSilentPoll = false) {
    if (isLoadingDashboard) return;
    isLoadingDashboard = true;
    try {
        const response = await fetch("/api/files");
        if (response.status === 401) {
            window.location.href = "/login?next=/dashboard";
            return;
        }
        if (!response.ok) {
            throw new Error("Failed to load dashboard data");
        }
        const data = await response.json();
        cachedFiles = data.files || [];
        cachedLogs = data.logs || [];
        cachedNotifications = data.notifications || [];

        if (data.stats) {
            if (totalFilesEl) totalFilesEl.textContent = data.stats.total_files ?? 0;
            if (activeFilesEl) activeFilesEl.textContent = data.stats.active_links ?? data.stats.active_files ?? 0;
            if (totalDownloadsEl) totalDownloadsEl.textContent = data.stats.successful_downloads ?? data.stats.total_downloads ?? 0;
            if (revokedLinksEl) revokedLinksEl.textContent = data.stats.revoked_links ?? 0;
            if (expiredLinksEl) expiredLinksEl.textContent = data.stats.expired_links ?? 0;
            if (unreadNotifsStatEl) unreadNotifsStatEl.textContent = data.stats.unread_notifications ?? 0;
            if (totalSizeEl) totalSizeEl.textContent = formatBytes(data.stats.total_bytes || 0);
        }

        if (data.security_score) {
            renderSecurityScore(data.security_score);
        }

        renderThreatAlerts(data.alerts || []);
        dispatchLiveAlertsForNewNotifications(cachedNotifications);
        renderNotifications(cachedNotifications, data.unread_notifications ?? 0);
        renderFilesList();
        startDashboardCountdownTick();
        renderActivityTimeline();

        if (!isSilentPoll) {
            checkSystemHealth();
        }

    } catch (err) {
        console.error("Dashboard load failed:", err);
        if (!isSilentPoll && fileList) {
            fileList.innerHTML = `<div class="status-message error">Failed to connect to VaultX API.</div>`;
        }
    } finally {
        isLoadingDashboard = false;
    }
}

function startPolling() {
    if (pollingTimer) clearInterval(pollingTimer);
    pollingTimer = setInterval(() => {
        if (document.visibilityState === "visible") {
            loadDashboard(true);
        }
    }, 4000);
}

// -----------------------------------------------------------------------------
// 10. EVENT LISTENERS
// -----------------------------------------------------------------------------
if (searchInput) {
    searchInput.addEventListener("input", (e) => {
        currentSearch = e.target.value.trim();
        renderFilesList();
    });
}

filterPills.forEach(pill => {
    pill.addEventListener("click", () => {
        filterPills.forEach(p => p.classList.remove("active"));
        pill.classList.add("active");
        currentFilter = pill.getAttribute("data-filter") || "all";
        renderFilesList();
    });
});

timelinePills.forEach(pill => {
    pill.addEventListener("click", () => {
        timelinePills.forEach(p => p.classList.remove("active"));
        pill.classList.add("active");
        currentTimelineFilter = pill.getAttribute("data-timeline-filter") || "all";
        renderActivityTimeline();
    });
});

if (notifBellBtn) {
    notifBellBtn.addEventListener("click", () => toggleNotifPanel());
}
if (unreadNotifStatCard) {
    unreadNotifStatCard.addEventListener("click", () => toggleNotifPanel(true));
}
if (closeNotifPanelBtn) {
    closeNotifPanelBtn.addEventListener("click", () => toggleNotifPanel(false));
}
if (markAllReadBtn) {
    markAllReadBtn.addEventListener("click", markAllNotificationsRead);
}
if (enableBrowserAlertsBtn) {
    enableBrowserAlertsBtn.addEventListener("click", requestBrowserNotifications);
}

if (recalculateScoreBtn) {
    recalculateScoreBtn.addEventListener("click", async () => {
        try {
            recalculateScoreBtn.disabled = true;
            recalculateScoreBtn.textContent = "⚡ Recalculating...";
            const res = await fetch("/api/security-score");
            if (res.ok) {
                const scoreData = await res.json();
                renderSecurityScore(scoreData);
                showToast("Security posture recalculated from live backend telemetry!", "success");
            }
        } catch (e) {
            showToast("Failed to recalculate score", "error");
        } finally {
            recalculateScoreBtn.disabled = false;
            recalculateScoreBtn.textContent = "⚡ Recalculate Score";
        }
    });
}

if (refreshBtn) {
    refreshBtn.addEventListener("click", async () => {
        refreshBtn.disabled = true;
        refreshBtn.classList.add("btn-spinning");
        await loadDashboard(false);
        showToast("Dashboard telemetry refreshed", "info");
        setTimeout(() => {
            refreshBtn.disabled = false;
            refreshBtn.classList.remove("btn-spinning");
        }, 600);
    });
}

document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") {
        loadDashboard(true);
    }
});

document.addEventListener("DOMContentLoaded", () => {
    syncBrowserNotificationUi();
    loadDashboard(false);
    startPolling();
});
