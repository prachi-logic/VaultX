/**
 * VaultX - Download and Decrypt Module
 * Supports:
 * - Password-protected PBKDF2 key unwrapping + backend unlock token verification
 * - One-Time Download confirmation & automatic link deactivation
 * - Client-side AES-256-GCM decryption & live expiry countdown
 */

document.addEventListener("DOMContentLoaded", async function () {
    const fileId = window.location.pathname.split("/").filter(Boolean).pop();
    const hash = window.location.hash;
    const rawHashKey = hash ? hash.substring(1) : "";

    const loadingCard = document.getElementById("loadingCard");
    const passwordCard = document.getElementById("passwordCard");
    const fileCard = document.getElementById("fileCard");
    const errorCard = document.getElementById("errorCard");
    const errorIcon = document.getElementById("errorIcon");
    const errorTitle = document.getElementById("errorTitle");
    const errorMessage = document.getElementById("errorMessage");

    // Password gate elements
    const passwordUnlockForm = document.getElementById("passwordUnlockForm");
    const unlockPasswordInput = document.getElementById("unlockPasswordInput");
    const toggleUnlockPasswordBtn = document.getElementById("toggleUnlockPasswordBtn");
    const verifyPasswordBtn = document.getElementById("verifyPasswordBtn");
    const passwordError = document.getElementById("passwordError");
    const pwExpiryPill = document.getElementById("pwExpiryPill");

    // File details elements
    const fileCardTitle = document.getElementById("fileCardTitle");
    const downloadPolicyBadges = document.getElementById("downloadPolicyBadges");
    const deactivatedBanner = document.getElementById("deactivatedBanner");
    const deactivatedBannerDetail = document.getElementById("deactivatedBannerDetail");

    const fileNameEl = document.getElementById("downloadFileName");
    const fileSizeEl = document.getElementById("downloadFileSize");
    const fileTypeEl = document.getElementById("downloadFileType");
    const fileDownloadsEl = document.getElementById("downloadFileDownloads");
    const fileIconEl = document.getElementById("downloadFileIcon");

    // Countdown elements
    const countdownDaysEl = document.getElementById("timerDays");
    const countdownHoursEl = document.getElementById("timerHours");
    const countdownMinsEl = document.getElementById("timerMins");
    const countdownSecsEl = document.getElementById("timerSecs");
    const countdownBarEl = document.getElementById("timerProgressBar");
    const countdownBadgeEl = document.getElementById("countdownBadge");

    const downloadBtn = document.getElementById("downloadBtn");
    const previewBtn = document.getElementById("previewBtn");
    const statusBox = document.getElementById("downloadStatus");
    const previewContainer = document.getElementById("previewContainer");
    const previewContent = document.getElementById("previewContent");

    let cachedMetadata = null;
    let activeKeyText = rawHashKey;
    let unlockToken = null;
    let decryptedBlobUrl = null;
    let decryptedDataArray = null;
    let countdownInterval = null;
    let lockoutInterval = null;
    let linkDeactivated = false;

    function formatBytes(bytes) {
        if (!bytes || bytes === 0) return "0 Bytes";
        const k = 1024;
        const sizes = ["Bytes", "KB", "MB", "GB"];
        const i = Math.floor(Math.log(bytes) / Math.log(k));
        return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + " " + sizes[i];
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
        return "📦";
    }

    function setStatus(msg, type = "info") {
        if (!statusBox) return;
        statusBox.textContent = msg;
        statusBox.className = "status-message " + type;
        statusBox.style.display = "block";
    }

    function showError(msg, title = "Unable to Decrypt File", icon = "⚠️") {
        if (countdownInterval) {
            clearInterval(countdownInterval);
            countdownInterval = null;
        }
        if (lockoutInterval) {
            clearInterval(lockoutInterval);
            lockoutInterval = null;
        }
        if (loadingCard) loadingCard.style.display = "none";
        if (passwordCard) passwordCard.style.display = "none";
        if (fileCard) fileCard.style.display = "none";
        if (errorCard) errorCard.style.display = "block";
        if (errorIcon) errorIcon.textContent = icon;
        if (errorTitle) errorTitle.textContent = title;
        if (errorMessage) errorMessage.textContent = msg;
    }

    function showDeactivatedState(downloadedAtUnix) {
        const tsText = downloadedAtUnix ? new Date(downloadedAtUnix * 1000).toLocaleString() : null;
        const msg = tsText
            ? `This one-time sharing link was successfully downloaded on ${tsText} and has been permanently deactivated.`
            : "This one-time sharing link was already downloaded and has been permanently deactivated.";
        showError(msg, "Download Completed — Link Deactivated", "✅");
    }

    function stopCountdownForDeactivation() {
        linkDeactivated = true;
        if (countdownInterval) {
            clearInterval(countdownInterval);
            countdownInterval = null;
        }
        if (countdownDaysEl) countdownDaysEl.textContent = "00";
        if (countdownHoursEl) countdownHoursEl.textContent = "00";
        if (countdownMinsEl) countdownMinsEl.textContent = "00";
        if (countdownSecsEl) countdownSecsEl.textContent = "00";
        if (countdownBarEl) {
            countdownBarEl.style.width = "100%";
            countdownBarEl.style.background = "var(--safe)";
        }
        if (countdownBadgeEl) {
            countdownBadgeEl.innerHTML = `<span class="badge badge-onetime-done">✅ Download Completed — Link Deactivated</span>`;
        }
        if (fileCardTitle) {
            fileCardTitle.textContent = "Download Completed — Link Deactivated";
        }
        if (deactivatedBanner) {
            deactivatedBanner.style.display = "flex";
        }
        if (deactivatedBannerDetail) {
            deactivatedBannerDetail.textContent = `Downloaded at ${new Date().toLocaleString()}. Sharing link automatically deactivated and server ciphertext purged.`;
        }
        if (downloadBtn) {
            downloadBtn.disabled = true;
            downloadBtn.innerHTML = "<span>✅ Download Completed — Link Deactivated</span>";
        }
        if (previewBtn) {
            previewBtn.disabled = true;
        }
    }

    function startCountdown(createdAt, expiresAt) {
        if (!expiresAt || linkDeactivated) return;
        if (countdownInterval) clearInterval(countdownInterval);

        const totalDuration = Math.max(1, expiresAt - createdAt);

        function tick() {
            if (linkDeactivated) {
                clearInterval(countdownInterval);
                return;
            }
            const now = Math.floor(Date.now() / 1000);
            const remaining = expiresAt - now;

            if (remaining <= 0) {
                if (countdownDaysEl) countdownDaysEl.textContent = "00";
                if (countdownHoursEl) countdownHoursEl.textContent = "00";
                if (countdownMinsEl) countdownMinsEl.textContent = "00";
                if (countdownSecsEl) countdownSecsEl.textContent = "00";
                if (countdownBarEl) countdownBarEl.style.width = "0%";
                if (countdownBadgeEl) {
                    countdownBadgeEl.innerHTML = `<span class="badge badge-expired">🚨 LINK EXPIRED</span>`;
                }
                if (pwExpiryPill) {
                    pwExpiryPill.innerHTML = `<span class="badge badge-expired">🚨 LINK EXPIRED</span>`;
                }

                if (downloadBtn) downloadBtn.disabled = true;
                if (previewBtn) previewBtn.disabled = true;
                if (verifyPasswordBtn) verifyPasswordBtn.disabled = true;
                setStatus("This secure link has expired. Decryption is no longer possible.", "error");

                clearInterval(countdownInterval);
                return;
            }

            const days = Math.floor(remaining / 86400);
            const hours = Math.floor((remaining % 86400) / 3600);
            const mins = Math.floor((remaining % 3600) / 60);
            const secs = remaining % 60;
            const pad = n => String(n).padStart(2, "0");

            if (countdownDaysEl) countdownDaysEl.textContent = pad(days);
            if (countdownHoursEl) countdownHoursEl.textContent = pad(hours);
            if (countdownMinsEl) countdownMinsEl.textContent = pad(mins);
            if (countdownSecsEl) countdownSecsEl.textContent = pad(secs);

            const percentRemaining = Math.max(0, Math.min(100, (remaining / totalDuration) * 100));
            if (countdownBarEl) {
                countdownBarEl.style.width = percentRemaining + "%";
                if (percentRemaining < 15) {
                    countdownBarEl.style.background = "var(--danger)";
                } else if (percentRemaining < 35) {
                    countdownBarEl.style.background = "var(--amber)";
                } else {
                    countdownBarEl.style.background = "var(--accent-gradient)";
                }
            }

            const timeLabel = `${days > 0 ? days + "d " : ""}${pad(hours)}:${pad(mins)}:${pad(secs)}`;
            if (countdownBadgeEl) {
                countdownBadgeEl.innerHTML = `
                    <span class="live-dot-pulse"></span>
                    <span>Self-destructs in <strong>${timeLabel}</strong></span>
                `;
            }
            if (pwExpiryPill) {
                pwExpiryPill.innerHTML = `<span class="live-dot-pulse"></span> Link expires in <strong>${timeLabel}</strong>`;
            }
        }

        tick();
        countdownInterval = setInterval(tick, 1000);
    }

    function showPasswordError(msg) {
        if (!passwordError) return;
        passwordError.textContent = msg;
        passwordError.style.display = "block";
    }

    function startLockoutCountdown(retrySeconds) {
        if (lockoutInterval) clearInterval(lockoutInterval);
        let remaining = Math.max(1, Math.ceil(retrySeconds));

        function updateLockUi() {
            if (remaining <= 0) {
                clearInterval(lockoutInterval);
                lockoutInterval = null;
                if (verifyPasswordBtn) {
                    verifyPasswordBtn.disabled = false;
                    verifyPasswordBtn.innerHTML = "<span>🔓 Verify Password &amp; Unlock</span>";
                }
                if (passwordError) passwordError.style.display = "none";
                return;
            }
            if (verifyPasswordBtn) {
                verifyPasswordBtn.disabled = true;
                verifyPasswordBtn.innerHTML = `<span>⏳ Locked (${remaining}s)</span>`;
            }
            showPasswordError(`Too many incorrect password attempts. Access temporarily locked for ${remaining}s.`);
            remaining -= 1;
        }

        updateLockUi();
        lockoutInterval = setInterval(updateLockUi, 1000);
    }

    function renderFileCard(meta) {
        cachedMetadata = meta;

        if (fileNameEl) fileNameEl.textContent = meta.filename;
        if (fileSizeEl) fileSizeEl.textContent = formatBytes(meta.size);
        if (fileTypeEl) fileTypeEl.textContent = meta.mime_type || "application/octet-stream";
        if (fileDownloadsEl) fileDownloadsEl.textContent = (meta.downloads || 0) + " downloads";
        if (fileIconEl) fileIconEl.textContent = getFileIcon(meta.filename);

        if (downloadPolicyBadges) {
            const badges = [`<span class="tag tag-success">🔐 ZERO-KNOWLEDGE ENCRYPTED</span>`];
            if (meta.one_time_download) {
                badges.push(`<span class="badge badge-onetime">⚡ ONE-TIME DOWNLOAD</span>`);
            }
            if (meta.password_protected) {
                badges.push(`<span class="badge badge-password">🔑 PASSWORD VERIFIED</span>`);
            }
            downloadPolicyBadges.innerHTML = badges.join(" ");
        }

        // Enforce single-use security: disable in-browser preview on One-Time Download links
        if (meta.one_time_download && previewBtn) {
            previewBtn.style.display = "none";
            setStatus("One-Time Download is enabled. Click 'Decrypt & Download File' to receive this file once.", "info");
        }

        startCountdown(meta.created_at, meta.expires_at);

        if (loadingCard) loadingCard.style.display = "none";
        if (passwordCard) passwordCard.style.display = "none";
        if (fileCard) fileCard.style.display = "block";
    }

    if (!rawHashKey) {
        showError("The secret decryption key is missing from this link. VaultX links require the '#<key>' fragment to decrypt files locally in your browser.");
        return;
    }

    // 1. Fetch File Metadata
    let initialMeta = null;
    try {
        const metaRes = await fetch("/api/files/" + encodeURIComponent(fileId) + "/meta");
        const meta = await metaRes.json();

        if (metaRes.status === 404) {
            if (meta.revoked) {
                showError("ACCESS REVOKED: This file was permanently revoked by the owner. The ciphertext has been purged from the server and the sharing link has been permanently deactivated.", "Access Revoked", "🚨");
            } else {
                showError("File not found. It may have been revoked or permanently deleted by the sender.");
            }
            return;
        }

        if (metaRes.status === 410) {
            if (meta.deactivated || meta.download_completed) {
                showDeactivatedState(meta.downloaded_at);
            } else {
                showError("This secure link has expired and the file has automatically self-destructed.", "Link Expired", "⏳");
            }
            return;
        }

        if (!metaRes.ok) {
            showError(meta.error || "Failed to retrieve file metadata from vault.");
            return;
        }

        initialMeta = meta;

        if (meta.password_protected) {
            if (loadingCard) loadingCard.style.display = "none";
            if (passwordCard) passwordCard.style.display = "block";
            startCountdown(meta.created_at, meta.expires_at);

            if (meta.retry_after && meta.retry_after > 0) {
                startLockoutCountdown(meta.retry_after);
            } else if (unlockPasswordInput) {
                unlockPasswordInput.focus();
            }
        } else {
            renderFileCard(meta);
        }

    } catch (err) {
        console.error("Meta retrieval error:", err);
        showError("Unable to reach the VaultX server. Please verify your connection.");
        return;
    }

    // Password Toggle & Submit
    if (toggleUnlockPasswordBtn && unlockPasswordInput) {
        toggleUnlockPasswordBtn.addEventListener("click", function () {
            const isHidden = unlockPasswordInput.type === "password";
            unlockPasswordInput.type = isHidden ? "text" : "password";
            toggleUnlockPasswordBtn.textContent = isHidden ? "🙈" : "👁️";
        });
    }

    if (passwordUnlockForm) {
        passwordUnlockForm.addEventListener("submit", async function (e) {
            e.preventDefault();
            if (!initialMeta) return;

            const password = unlockPasswordInput ? unlockPasswordInput.value : "";
            if (!password) {
                showPasswordError("Please enter the password to unlock this file.");
                return;
            }

            try {
                if (verifyPasswordBtn) {
                    verifyPasswordBtn.disabled = true;
                    verifyPasswordBtn.innerHTML = "<span>🔐 Deriving PBKDF2 Key &amp; Verifying...</span>";
                }
                if (passwordError) passwordError.style.display = "none";

                const { kek, authProof } = await window.VaultXEncryption.derivePasswordKeys(
                    password,
                    initialMeta.kdf_salt,
                    initialMeta.kdf_iterations || 150000
                );

                const res = await fetch("/api/files/" + encodeURIComponent(fileId) + "/verify-password", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ auth_proof: authProof })
                });
                const data = await res.json();

                if (res.status === 429) {
                    startLockoutCountdown(data.retry_after || 60);
                    return;
                }

                if (res.status === 410) {
                    if (data.deactivated || data.download_completed) {
                        showDeactivatedState();
                    } else {
                        showError("This secure link has expired.", "Link Expired", "⏳");
                    }
                    return;
                }

                if (!res.ok) {
                    showPasswordError(data.error || "Incorrect password. Please try again.");
                    if (verifyPasswordBtn) {
                        verifyPasswordBtn.disabled = false;
                        verifyPasswordBtn.innerHTML = "<span>🔓 Verify Password &amp; Unlock</span>";
                    }
                    if (unlockPasswordInput) {
                        unlockPasswordInput.select();
                        unlockPasswordInput.focus();
                    }
                    return;
                }

                // Unwrap the AES-256-GCM File Encryption Key locally in browser RAM
                activeKeyText = await window.VaultXEncryption.unwrapAesKeyWithDerivedKek(rawHashKey, kek);
                unlockToken = data.unlock_token;
                if (unlockPasswordInput) unlockPasswordInput.value = "";

                renderFileCard(data.file);

            } catch (err) {
                console.error("Password verification error:", err);
                showPasswordError(err.message || "Failed to verify password or unwrap encryption key.");
                if (verifyPasswordBtn) {
                    verifyPasswordBtn.disabled = false;
                    verifyPasswordBtn.innerHTML = "<span>🔓 Verify Password &amp; Unlock</span>";
                }
            }
        });
    }

    // Helper: Fetch ciphertext & decrypt payload locally (returns downloadToken too)
    async function fetchAndDecryptPayload() {
        if (linkDeactivated) {
            throw new Error("Download Completed — Link Deactivated");
        }

        if (decryptedBlobUrl && decryptedDataArray && !cachedMetadata.one_time_download) {
            return { blobUrl: decryptedBlobUrl, data: decryptedDataArray, downloadToken: null };
        }

        if (!window.VaultXEncryption) {
            throw new Error("VaultX encryption engine not available.");
        }

        setStatus("1/4 Fetching encrypted binary payload from server-blind vault...", "info");
        const headers = {};
        if (unlockToken) {
            headers["X-VaultX-Unlock-Token"] = unlockToken;
        }

        const fileRes = await fetch("/api/files/" + encodeURIComponent(fileId), { headers });
        if (!fileRes.ok) {
            const errData = await fileRes.json().catch(() => ({}));
            if (fileRes.status === 410 && (errData.deactivated || errData.download_completed)) {
                stopCountdownForDeactivation();
            }
            throw new Error(errData.error || "Failed to download encrypted data (status " + fileRes.status + ").");
        }

        const downloadToken = fileRes.headers.get("X-VaultX-Download-Token") || "";
        const encryptedData = await fileRes.arrayBuffer();

        setStatus("2/4 Reconstructing 256-bit AES key & verifying GCM integrity tag...", "info");
        let decrypted;
        try {
            decrypted = await window.VaultXEncryption.decryptFile(
                encryptedData,
                cachedMetadata.iv,
                activeKeyText
            );
        } catch (cryptoErr) {
            // Release download lease if decryption failed before confirmation
            fetch("/api/files/" + encodeURIComponent(fileId) + "/report-failure", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({
                    reason: "Decryption tag failure or invalid key",
                    download_token: downloadToken
                })
            }).catch(() => {});
            throw cryptoErr;
        }

        setStatus("3/4 Decryption verified in browser RAM!", "success");
        decryptedDataArray = decrypted;
        const blob = new Blob([decrypted], { type: cachedMetadata.mime_type || "application/octet-stream" });
        decryptedBlobUrl = URL.createObjectURL(blob);

        return { blobUrl: decryptedBlobUrl, data: decryptedDataArray, downloadToken };
    }

    async function confirmDownloadOnServer(downloadToken) {
        if (!downloadToken) return null;
        const headers = { "Content-Type": "application/json" };
        if (unlockToken) {
            headers["X-VaultX-Unlock-Token"] = unlockToken;
        }
        const confirmRes = await fetch("/api/files/" + encodeURIComponent(fileId) + "/confirm-download", {
            method: "POST",
            headers,
            body: JSON.stringify({ download_token: downloadToken })
        });
        const confirmData = await confirmRes.json().catch(() => ({}));
        if (!confirmRes.ok) {
            throw new Error(confirmData.error || "Download confirmation failed.");
        }
        return confirmData;
    }

    // 2. Download Button Handler
    if (downloadBtn) {
        downloadBtn.addEventListener("click", async function () {
            if (linkDeactivated) return;

            try {
                downloadBtn.disabled = true;
                const { blobUrl, downloadToken } = await fetchAndDecryptPayload();

                setStatus("4/4 Saving decrypted file & confirming download...", "success");

                const a = document.createElement("a");
                a.href = blobUrl;
                a.download = cachedMetadata.filename || "decrypted-file";
                document.body.appendChild(a);
                a.click();
                document.body.removeChild(a);

                // Confirm download AFTER client-side decryption and download trigger
                if (downloadToken) {
                    const confirmData = await confirmDownloadOnServer(downloadToken);
                    if (confirmData && fileDownloadsEl) {
                        cachedMetadata.downloads = confirmData.downloads;
                        fileDownloadsEl.textContent = confirmData.downloads + " downloads";
                    }
                    if (confirmData && confirmData.deactivated) {
                        stopCountdownForDeactivation();
                        setStatus("Download Completed — Link Deactivated", "success");
                        if (window.VaultXSharing) {
                            window.VaultXSharing.showToast("Download Completed — Link Deactivated", "success");
                        }
                        return;
                    }
                }

                if (window.VaultXSharing) {
                    window.VaultXSharing.showToast(`Decrypted & downloaded "${cachedMetadata.filename}"`, "success");
                }

            } catch (err) {
                console.error("Download Error:", err);
                setStatus("Decryption failed: " + (err.message || "Invalid decryption key or corrupted ciphertext."), "error");
                if (window.VaultXSharing) {
                    window.VaultXSharing.showToast(err.message || "Decryption failed", "error");
                }
            } finally {
                if (!linkDeactivated) {
                    downloadBtn.disabled = false;
                }
            }
        });
    }

    // 3. View / Preview Button Handler (Normal links only)
    if (previewBtn) {
        previewBtn.addEventListener("click", async function () {
            if (linkDeactivated || (cachedMetadata && cachedMetadata.one_time_download)) return;

            try {
                previewBtn.disabled = true;
                const { blobUrl, data, downloadToken } = await fetchAndDecryptPayload();
                const mime = (cachedMetadata.mime_type || "").toLowerCase();
                const fname = (cachedMetadata.filename || "").toLowerCase();

                if (!previewContainer || !previewContent) return;

                previewContent.innerHTML = "";
                previewContainer.style.display = "block";

                if (mime.startsWith("image/") || /\.(png|jpe?g|gif|webp|svg|bmp|ico)$/i.test(fname)) {
                    const img = document.createElement("img");
                    img.src = blobUrl;
                    img.alt = cachedMetadata.filename;
                    img.className = "preview-image";
                    previewContent.appendChild(img);
                    setStatus("Image preview decrypted and rendered.", "success");
                } else if (
                    mime.startsWith("text/") ||
                    mime === "application/json" ||
                    mime === "application/javascript" ||
                    /\.(txt|json|md|py|js|html|css|csv|log|sh|xml|yaml|yml|sql|rs|go|java|c|cpp|h)$/i.test(fname)
                ) {
                    const text = new TextDecoder().decode(data);
                    const pre = document.createElement("pre");
                    pre.className = "preview-code";
                    pre.textContent = text.slice(0, 100000);
                    if (text.length > 100000) {
                        const note = document.createElement("p");
                        note.className = "preview-note";
                        note.textContent = "Showing first 100 KB of decrypted text. Download to see full content.";
                        previewContent.appendChild(note);
                    }
                    previewContent.appendChild(pre);
                    setStatus("Text file preview decrypted and loaded.", "success");
                } else if (mime.startsWith("audio/") || /\.(mp3|wav|ogg|m4a|aac|flac)$/i.test(fname)) {
                    const audio = document.createElement("audio");
                    audio.controls = true;
                    audio.src = blobUrl;
                    audio.className = "preview-media";
                    previewContent.appendChild(audio);
                    setStatus("Audio decrypted and ready to play.", "success");
                } else if (mime.startsWith("video/") || /\.(mp4|webm|ogv|mov)$/i.test(fname)) {
                    const video = document.createElement("video");
                    video.controls = true;
                    video.src = blobUrl;
                    video.className = "preview-media";
                    previewContent.appendChild(video);
                    setStatus("Video decrypted and ready to play.", "success");
                } else if (mime === "application/pdf" || fname.endsWith(".pdf")) {
                    const iframe = document.createElement("iframe");
                    iframe.src = blobUrl;
                    iframe.className = "preview-frame";
                    iframe.title = cachedMetadata.filename;
                    previewContent.appendChild(iframe);
                    setStatus("PDF preview decrypted.", "success");
                } else {
                    const msg = document.createElement("div");
                    msg.className = "preview-unsupported";
                    msg.innerHTML = `
                        <p>In-browser preview is not supported for <code>${cachedMetadata.mime_type}</code>.</p>
                        <p>Click <strong>Decrypt &amp; Download</strong> above to save and open it on your device.</p>
                    `;
                    previewContent.appendChild(msg);
                    setStatus("In-browser preview not supported for this format. Please download.", "info");
                }

                // Confirm normal download/access for previewed payload
                if (downloadToken) {
                    const confirmData = await confirmDownloadOnServer(downloadToken);
                    if (confirmData && fileDownloadsEl) {
                        cachedMetadata.downloads = confirmData.downloads;
                        fileDownloadsEl.textContent = confirmData.downloads + " downloads";
                    }
                }

                previewContainer.scrollIntoView({ behavior: "smooth", block: "nearest" });

            } catch (err) {
                console.error("Preview Error:", err);
                setStatus("Decryption preview failed: " + (err.message || "Invalid key."), "error");
            } finally {
                previewBtn.disabled = false;
            }
        });
    }
});
