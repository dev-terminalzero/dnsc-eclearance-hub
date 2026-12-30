// Show/hide helper. Hiding also sets the hidden attribute so the state is
// visible in the markup; showing keeps the explicit display value the UI has
// always used, so rendering is unchanged. Assigning el.style.display is exempt
// from the CSP's style-src-attr: only inline style attributes are blocked.
function setShown(el, display) {
  if (!el) return;
  el.hidden = display === "none";
  el.style.display = display;
}

// --- LAZY ASSET LOADERS (Performance: ship neither library on first paint) ---
      let _qrcodeLoadPromise = null;
      function ensureQRCodeLoaded() {
        if (typeof window.QRCode !== "undefined") return Promise.resolve();
        if (_qrcodeLoadPromise) return _qrcodeLoadPromise;
        _qrcodeLoadPromise = new Promise((resolve, reject) => {
          const s = document.createElement("script");
          s.src = "/static/qrcode.min.js?v=1";
          s.async = true;
          s.onload = () => resolve();
          s.onerror = () => {
            _qrcodeLoadPromise = null;
            reject(new Error("Failed to load the QR generator library."));
          };
          document.head.appendChild(s);
        });
        return _qrcodeLoadPromise;
      }

      let _jsqrLoadPromise = null;
      function ensureJsQRLoaded() {
        if (typeof window.jsQR !== "undefined") return Promise.resolve();
        if (_jsqrLoadPromise) return _jsqrLoadPromise;
        _jsqrLoadPromise = new Promise((resolve, reject) => {
          const s = document.createElement("script");
          s.src = "/static/jsQR.min.js?v=1";
          s.async = true;
          s.onload = () => resolve();
          s.onerror = () => {
            _jsqrLoadPromise = null;
            reject(new Error("Failed to load QR scanner library."));
          };
          document.head.appendChild(s);
        });
        return _jsqrLoadPromise;
      }

// --- SESSION STATE ---
      let currentAuth = null;
      let lastGeneratedToken = "";
      let lastVerifiedStudentId = "";

      function checkSession() {
        const raw = sessionStorage.getItem("dnsc_auth");
        if (raw) {
          try {
            currentAuth = JSON.parse(raw);
          } catch (e) {
            currentAuth = null;
          }
          // Discard legacy/corrupt sessions that lack a bearer token.
          if (!currentAuth || !currentAuth.token) {
            currentAuth = null;
            sessionStorage.removeItem("dnsc_auth");
          }
        }
        updateSessionUI();
      }

      function updateSessionUI() {
        const indicator = document.getElementById("sessionIndicator");
        const authBtn = document.getElementById("authBtn");
        const officeLock = document.getElementById("officeLockScreen");
        const officeContent = document.getElementById("officePortalContent");
        const adminLock = document.getElementById("adminLockScreen");
        const adminContent = document.getElementById("adminPortalContent");
        const adminClearBtn = document.getElementById("adminClearBtn");
        const menuAvatar = document.getElementById("userMenuAvatar");
        const menuLabel = document.getElementById("userMenuLabel");
        const dropName = document.getElementById("dropdownUserName");
        const dropRole = document.getElementById("dropdownUserRole");
        const dropAccess = document.getElementById("dropdownAccessLevel");
        const dropOfficeRow = document.getElementById("dropdownOfficeRow");
        const dropOfficeVal = document.getElementById("dropdownOfficeValue");
        const dropAction = document.getElementById("dropdownActionBtn");
        const tabBtnOffices = document.getElementById("tabBtnOffices");
        const tabBtnAdmin = document.getElementById("tabBtnAdmin");

        if (currentAuth) {
          if (menuAvatar)
            menuAvatar.innerText = currentAuth.username.charAt(0).toUpperCase();
          if (menuLabel)
            menuLabel.innerHTML = `<strong>${escapeHtml(currentAuth.username)}</strong> [${escapeHtml(currentAuth.office)}]`;
          if (dropName) dropName.innerText = currentAuth.username;
          if (dropRole)
            dropRole.innerText = currentAuth.isAdmin
              ? "Administrator Account"
              : "Staff Officer Account";
          if (dropAccess)
            dropAccess.innerText = currentAuth.isAdmin
              ? "Full System Administrator"
              : "Office Staff Sign-Off";
          if (dropOfficeRow) setShown(dropOfficeRow, "flex");
          if (dropOfficeVal) dropOfficeVal.innerText = currentAuth.office;
          if (dropAction) {
            dropAction.innerText = "Sign Out / End Session";
            dropAction.className = "btn btn-dropdown-action btn-dropdown-logout";
          }
          if (indicator)
            indicator.innerHTML = `<span><strong>${escapeHtml(currentAuth.username)}</strong> (${escapeHtml(currentAuth.office)}${currentAuth.isAdmin ? " | Admin" : ""})</span>`;
          if (authBtn) {
            authBtn.innerText = "Logout";
            authBtn.className = "btn btn-danger btn-sm";
            authBtn.onclick = handleLogout;
          }
          if (officeLock) setShown(officeLock, "none");
          if (officeContent) setShown(officeContent, "block");
          const offSel = document.getElementById("officeSelect");
          if (offSel) {
            if (!currentAuth.isAdmin) {
              offSel.value = currentAuth.office;
              offSel.disabled = true;
            } else {
              offSel.disabled = false;
            }
          }
          if (currentAuth.isAdmin) {
            if (adminLock) setShown(adminLock, "none");
            if (adminContent) setShown(adminContent, "block");
            if (adminClearBtn) setShown(adminClearBtn, "inline-flex");
          } else {
            if (adminLock) setShown(adminLock, "block");
            if (adminContent) setShown(adminContent, "none");
            if (adminClearBtn) setShown(adminClearBtn, "none");
          }
        } else {
          if (menuAvatar) menuAvatar.innerText = "G";
          if (menuLabel) menuLabel.innerText = "Guest (Public Access)";
          if (dropName) dropName.innerText = "Guest User";
          if (dropRole) dropRole.innerText = "Public Student Inquiry Mode";
          if (dropAccess) dropAccess.innerText = "Public Student Access";
          if (dropOfficeRow) setShown(dropOfficeRow, "none");
          if (dropOfficeVal) dropOfficeVal.innerText = "—";
          if (dropAction) {
            dropAction.innerText = "Staff Sign In";
            dropAction.className = "btn btn-dropdown-action btn-dropdown-login";
          }
          if (indicator)
            indicator.innerHTML = "<span>Guest (Public Access)</span>";
          if (authBtn) {
            authBtn.innerText = "Staff Login";
            authBtn.className = "btn btn-gold btn-sm";
            authBtn.onclick = openLoginModal;
          }
          if (officeLock) setShown(officeLock, "block");
          if (officeContent) setShown(officeContent, "none");
          if (adminLock) setShown(adminLock, "block");
          if (adminContent) setShown(adminContent, "none");
          if (adminClearBtn) setShown(adminClearBtn, "none");
        }

        // Unconditional Role-Based Navigation Tab Visibility
        if (tabBtnOffices) {
          setShown(tabBtnOffices, currentAuth ? "inline-block" : "none");
        }
        if (tabBtnAdmin) {
          setShown(tabBtnAdmin, (currentAuth && currentAuth.isAdmin) ? "inline-block" : "none");
        }
      }
      let demoModeEnabled = false;
      let demoAccounts = {};
      (async function loadServerConfig() {
        try {
          const resp = await fetch("/health");
          if (resp.ok) {
            const data = await resp.json();
            demoModeEnabled = Boolean(data.demo_mode);
            if (demoModeEnabled) {
              const demoResp = await fetch("/auth/demo-accounts");
              if (demoResp.ok) {
                const demoData = await demoResp.json();
                demoAccounts = demoData.accounts || {};
                // The API omits roles whose password was overridden on the
                // server, so only offer the accounts that still have a public
                // demo password.
                demoModeEnabled = Object.keys(demoAccounts).length > 0;
                applyDemoAccountOptions();
              } else {
                demoModeEnabled = false;
              }
            }
            const block = document.getElementById("demoQuickFillBlock");
            if (block) setShown(block, demoModeEnabled ? "block" : "none");
          }
        } catch (_err) {
          demoModeEnabled = false;
        }
      })();

      function openLoginModal(prefillUser = "") {
        document.getElementById("loginModal").classList.add("active");
        document.getElementById("loginError").innerText = "";
        const block = document.getElementById("demoQuickFillBlock");
        if (block) setShown(block, demoModeEnabled ? "block" : "none");
        if (prefillUser && demoModeEnabled) {
          document.getElementById("quickFillSelect").value = prefillUser;
          handleQuickFill();
        }
      }

      function closeLoginModal() {
        document.getElementById("loginModal").classList.remove("active");
      }

      function applyDemoAccountOptions() {
        const select = document.getElementById("quickFillSelect");
        if (!select) return;
        Array.from(select.options).forEach((option) => {
          if (
            option.value &&
            !Object.prototype.hasOwnProperty.call(demoAccounts, option.value)
          ) {
            option.remove();
          }
        });
      }

      function handleQuickFill() {
        const val = document.getElementById("quickFillSelect").value;
        const u = document.getElementById("loginUsername");
        const p = document.getElementById("loginPassword");
        if (demoModeEnabled && Object.prototype.hasOwnProperty.call(demoAccounts, val)) {
          u.value = val;
          p.value = demoAccounts[val];
        }
      }

            function resetAllTabStates() {
        // 1. Reset Tab 1 (tab-lookup: Student Clearance Inquiry)
        const sidInput = document.getElementById("searchStudentId");
        if (sidInput) sidInput.value = "";
        const factorInput = document.getElementById("searchAuthFactor");
        if (factorInput) factorInput.value = "";
        const stuCard = document.getElementById("studentDetailsCard");
        if (stuCard) setShown(stuCard, "none");

        ["stuName", "stuId", "stuMasked", "stuProg", "stuYear", "slaTarget", "slaDays"].forEach((id) => {
          const el = document.getElementById(id);
          if (el) el.innerText = "";
        });

        const overallBadge = document.getElementById("stuOverallBadge");
        if (overallBadge) {
          overallBadge.className = "badge badge-secondary";
          overallBadge.innerText = "NO DATA";
        }

        const stuTableBody = document.getElementById("studentOfficeTableBody");
        if (stuTableBody) stuTableBody.innerHTML = "";

        resetClearanceProgress();

        const qrContainer = document.getElementById("qrContainer");
        if (qrContainer) setShown(qrContainer, "none");
        const qrcode = document.getElementById("qrcode");
        if (qrcode) qrcode.innerHTML = "";
        const jwtDisplay = document.getElementById("jwtTokenDisplay");
        if (jwtDisplay) jwtDisplay.innerText = "";

        // Reset Printable Slip elements (without destroying DOM template container)
        const printSlip = document.getElementById("printableSlip");
        if (printSlip) setShown(printSlip, "none");
        const printTable = document.getElementById("printTableBody");
        if (printTable) printTable.innerHTML = "";
        const printQR = document.getElementById("printQR");
        if (printQR) printQR.innerHTML = "";
        ["printName", "printId", "printMasked", "printProg", "printYear", "printDate", "printDocTitle", "printStatusNotice", "printQRLabel"].forEach((id) => {
          const el = document.getElementById(id);
          if (el) el.innerText = "";
        });

        // 2. Reset Tab 2 (tab-offices: Office Clearance Queues)
        const qTbody = document.getElementById("officeQueueTbody");
        if (qTbody) qTbody.innerHTML = "";
        const qSearch = document.getElementById("queueSearchInput");
        if (qSearch) qSearch.value = "";
        const qBadge = document.getElementById("queueCountBadge");
        if (qBadge) qBadge.innerText = "0 Pending";
        const qUpdated = document.getElementById("queueLastUpdated");
        if (qUpdated) qUpdated.innerText = "Never";

        // 3. Reset Tab 3 (tab-verify: Cryptographic QR Verifier)
        const vInput = document.getElementById("verifyTokenInput");
        if (vInput) vInput.value = "";
        const vResCard = document.getElementById("verifyResultCard");
        if (vResCard) setShown(vResCard, "none");
        const vAlert = document.getElementById("verifyAlert");
        if (vAlert) {
          setShown(vAlert, "none");
          vAlert.innerHTML = "";
        }
        const vDetails = document.getElementById("verifyDetails");
        if (vDetails) vDetails.innerHTML = "";

        const qrInput = document.getElementById("qrImageInput");
        if (qrInput) qrInput.value = "";
        const dropZone = document.getElementById("qrDropZone");
        if (dropZone) {
          dropZone.classList.remove("drag-over");
          dropZone.innerHTML = `
            <div class="u-fs-175rem u-text-primary u-mb-025rem">[QR]</div>
            <div class="u-fw-600 u-text-dark u-mb-025rem">
              Drag and drop DNSC Clearance QR image here
            </div>
            <div class="u-fs-08rem u-text-muted u-mb-05rem">
              Supports PNG, JPG, or WEBP official clearance slip images
            </div>
            <label for="qrImageInput" class="btn btn-outline u-pointer u-p-025rem-075rem u-fs-08rem">
              Select QR Image File
            </label>
          `;
        }
        const tamperSec = document.getElementById("tamperSection");
        if (tamperSec) setShown(tamperSec, "none");

        // 4. Reset Tab 4 (tab-admin: Ingestion & Quarantine Audit Logs)
        ["statRegistrar", "statLibrary", "statAccounting", "statHolds"].forEach((id) => {
          const el = document.getElementById(id);
          if (el) el.innerText = "0";
        });
        const quTbody = document.getElementById("quarantineTbody");
        if (quTbody) {
          quTbody.innerHTML = '<tr><td class="u-ta-center u-text-muted" colspan="5">Click "Trigger Ingestion Pipeline" to synchronize upstream data and view quarantine audit logs.</td></tr>';
        }

        // 5. Reset Login Form & Modal Inputs
        const uInput = document.getElementById("loginUsername");
        if (uInput) uInput.value = "";
        const pInput = document.getElementById("loginPassword");
        if (pInput) pInput.value = "";
        const errDiv = document.getElementById("loginError");
        if (errDiv) errDiv.innerText = "";
        const quickFill = document.getElementById("quickFillSelect");
        if (quickFill) quickFill.value = "";

        // 6. Reset In-Memory Cryptographic & Session Cache
        sessionStorage.removeItem("dnsc_otp_token");
        lastGeneratedToken = "";
        lastVerifiedStudentId = "";
        if (queuePollInterval) {
          clearInterval(queuePollInterval);
          queuePollInterval = null;
        }
      }

      async function handleLoginSubmit(e) {
        e.preventDefault();
        const u = document.getElementById("loginUsername").value.trim();
        const p = document.getElementById("loginPassword").value.trim();
        const errDiv = document.getElementById("loginError");

        try {
          const res = await fetch("/auth/login", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ username: u, password: p }),
          });

          if (res.status === 401) {
            errDiv.innerText = "Invalid username or password.";
            return;
          }
          if (!res.ok) {
            throw new Error("Login failed with status " + res.status);
          }

          // Store only the server-issued bearer token — never the password.
          // Office and admin flag come from the server, not the client.
          const data = await res.json();
          currentAuth = {
            token: data.token,
            username: data.username,
            office: data.office,
            isAdmin: !!data.is_admin,
            expires_at: data.expires_at,
          };
          sessionStorage.setItem("dnsc_auth", JSON.stringify(currentAuth));

          // Purge all guest DOM inquiry states to prevent cross-session PII exposure
          resetAllTabStates();

          closeLoginModal();
          updateSessionUI();

          const activeTab = getActiveTabId();
          if (activeTab === "tab-lookup") {
            showTab("tab-offices");
            pulseActiveTabContainer("tab-offices");
          } else if (activeTab === "tab-offices") {
            loadOfficeQueue();
            pulseActiveTabContainer("tab-offices");
          } else {
            pulseActiveTabContainer(activeTab);
          }

          showReactiveToast("Authenticated as " + currentAuth.username + " (" + currentAuth.office + ")", "info");
        } catch (err) {
          errDiv.innerText = "Authentication error: " + err.message;
        }
      }

      function toggleUserDropdown(e) {
        if (e) e.stopPropagation();
        const menu = document.getElementById("userDropdownMenu");
        const btn = document.getElementById("userMenuBtn");
        if (!menu || !btn) return;
        const isShown = menu.classList.contains("show");
        if (isShown) {
          menu.classList.remove("show");
          btn.setAttribute("aria-expanded", "false");
        } else {
          menu.classList.add("show");
          btn.setAttribute("aria-expanded", "true");
        }
      }

      function closeUserDropdown() {
        const menu = document.getElementById("userDropdownMenu");
        const btn = document.getElementById("userMenuBtn");
        if (menu) menu.classList.remove("show");
        if (btn) btn.setAttribute("aria-expanded", "false");
      }

      document.addEventListener("click", function (e) {
        const wrapper = document.getElementById("authDropdownWrapper");
        if (wrapper && !wrapper.contains(e.target)) {
          closeUserDropdown();
        }
      });

      document.addEventListener("keydown", function (e) {
        if (e.key === "Escape") {
          closeUserDropdown();
        }
      });

      function handleDropdownAction() {
        closeUserDropdown();
        if (currentAuth) {
          handleLogout();
        } else {
          openLoginModal();
        }
      }

            function handleLogout() {
        const activeTabBeforeLogout = getActiveTabId();

        // Best-effort server-side revocation; local state is cleared below.
        if (currentAuth && currentAuth.token) {
          fetch("/auth/logout", {
            method: "POST",
            headers: { Authorization: "Bearer " + currentAuth.token },
          }).catch(() => {});
        }

        sessionStorage.removeItem("dnsc_auth");
        currentAuth = null;

        // Reset all views and purge transient state across all tabs
        resetAllTabStates();
        updateSessionUI();

        // Safe tab routing: route to public student lookup in clean default state
        showTab("tab-lookup");
        pulseActiveTabContainer("tab-lookup");

        showReactiveToast("Signed out. All views reset to default.", "danger");
      }

      function getActiveTabId() {
        const activePane = document.querySelector(".tab-pane.active");
        if (activePane && activePane.id) return activePane.id;
        return "tab-lookup";
      }

      function pulseActiveTabContainer(tabId) {
        const targetId = tabId || getActiveTabId();
        const el = document.getElementById(targetId);
        if (!el) return;
        el.style.transition = "opacity 0.18s ease";
        el.style.opacity = "0.35";
        setTimeout(() => {
          el.style.opacity = "1";
        }, 140);
      }

      function showReactiveToast(message, type = "info") {
        let toast = document.getElementById("spaReactiveToast");
        if (!toast) {
          toast = document.createElement("div");
          toast.id = "spaReactiveToast";
          toast.style.cssText =
            "position:fixed;bottom:20px;right:20px;z-index:9999;padding:0.75rem 1.25rem;border-radius:6px;font-size:0.875rem;font-weight:600;box-shadow:0 4px 12px rgba(0,0,0,0.18);transition:opacity 0.25s ease, transform 0.25s ease;opacity:0;transform:translateY(10px);pointer-events:none;";
          document.body.appendChild(toast);
        }
        toast.style.background = type === "danger" ? "#a92219" : "#145a32";
        toast.style.color = "#ffffff";
        toast.textContent = message;
        toast.style.opacity = "1";
        toast.style.transform = "translateY(0)";
        if (window._toastTimer) clearTimeout(window._toastTimer);
        window._toastTimer = setTimeout(() => {
          toast.style.opacity = "0";
          toast.style.transform = "translateY(10px)";
        }, 2600);
      }

      async function refreshActiveTabView(reason = "sync") {
        const activeTab = getActiveTabId();

        if (activeTab === "tab-lookup") {
          const sidEl = document.getElementById("searchStudentId");
          const factorEl = document.getElementById("searchAuthFactor");
          const cardEl = document.getElementById("studentDetailsCard");
          if (
            sidEl &&
            factorEl &&
            sidEl.value.trim() &&
            factorEl.value.trim() &&
            cardEl &&
            !cardEl.hidden
          ) {
            await searchStudent();
          }
        } else if (activeTab === "tab-offices") {
          if (currentAuth) {
            await loadOfficeQueue();
          }
        } else if (activeTab === "tab-verify") {
          const tokenInput = document.getElementById("verifyTokenInput");
          const resCard = document.getElementById("verifyResultCard");
          if (
            tokenInput &&
            tokenInput.value.trim() &&
            resCard &&
            !resCard.hidden
          ) {
            await verifySlip();
          }
        }
      }

      function showTab(tabId, ev) {
        // Role-based route guard
        if (tabId === "tab-offices" && !currentAuth) {
          showReactiveToast("Office Sign-Off requires staff credentials.", "warning");
          tabId = "tab-lookup";
        }
        if (tabId === "tab-admin" && (!currentAuth || !currentAuth.isAdmin)) {
          showReactiveToast("Admin & Ingestion requires administrator credentials.", "warning");
          tabId = "tab-lookup";
        }

        document
          .querySelectorAll(".tab-pane")
          .forEach((el) => el.classList.remove("active"));
        document
          .querySelectorAll(".tab-btn")
          .forEach((el) => el.classList.remove("active"));
        const targetPane = document.getElementById(tabId);
        if (targetPane) targetPane.classList.add("active");
        if (ev && ev.target && ev.target.classList.contains("tab-btn")) {
          ev.target.classList.add("active");
        } else {
          const matchBtn = document.querySelector(`.tab-btn[data-tab="${tabId}"]`);
          if (matchBtn) matchBtn.classList.add("active");
        }
        if (window.location.hash !== `#${tabId}`) {
          history.replaceState(null, "", `#${tabId}`);
        }

        // Hybrid Auto-Refresh Lifecycle
        if (queuePollInterval) {
          clearInterval(queuePollInterval);
          queuePollInterval = null;
        }

        if (tabId === "tab-offices" && currentAuth) {
          loadOfficeQueue();
          if (autoPollEnabled) {
            queuePollInterval = setInterval(() => {
              if (
                autoPollEnabled &&
                document
                  .getElementById("tab-offices")
                  .classList.contains("active") &&
                currentAuth
              ) {
                loadOfficeQueue();
              }
            }, 15000);
          }
        } else if (
          tabId === "tab-admin" &&
          currentAuth &&
          currentAuth.isAdmin
        ) {
          // Quarantine audit log remains hidden until Trigger Ingestion Pipeline is run
        }

        refreshActiveTabView("tab_switch");
      }

      // --- CLEARANCE STATUS PROGRESS BAR ---
      // Always shows all four offices in institutional order, including offices
      // the API did not return a record for (those count as PENDING).
      const PROGRESS_OFFICE_ORDER = ["REGISTRAR", "LIBRARY", "ACCOUNTING", "OSA"];

      function progressStatusLabel(status) {
        if (status === "CLEARED") return "Cleared";
        if (status === "HOLD") return "On hold";
        return "Pending";
      }

      function renderClearanceProgress(officesList) {
        const panel = document.getElementById("clearanceProgress");
        const track = document.getElementById("progressTrack");
        const fill = document.getElementById("progressFill");
        const percentEl = document.getElementById("progressPercent");
        const summaryEl = document.getElementById("progressSummary");
        const stepsEl = document.getElementById("progressSteps");
        if (!panel || !track || !fill || !percentEl || !summaryEl || !stepsEl)
          return;

        const statusByOffice = new Map();
        (officesList || []).forEach((off) => {
          if (!off || !off.office) return;
          statusByOffice.set(
            String(off.office).toUpperCase(),
            String(off.status || "PENDING").toUpperCase(),
          );
        });

        const offices = PROGRESS_OFFICE_ORDER.map((name) => ({
          name: name,
          status: statusByOffice.get(name) || "PENDING",
        }));
        const total = offices.length;
        const cleared = offices.filter((o) => o.status === "CLEARED").length;
        const holds = offices.filter((o) => o.status === "HOLD").length;
        const pending = Math.max(0, total - cleared - holds);
        const percent = Math.round((cleared / total) * 100);

        fill.style.width = percent + "%";
        percentEl.textContent = percent + "%";
        track.setAttribute("aria-valuenow", String(cleared));
        track.setAttribute("aria-valuemax", String(total));
        track.setAttribute(
          "aria-valuetext",
          cleared +
            " of " +
            total +
            " offices cleared" +
            (holds ? ", " + holds + " on hold" : ""),
        );
        panel.classList.toggle("is-complete", cleared === total);
        panel.classList.toggle("has-holds", holds > 0);

        if (cleared === total) {
          summaryEl.textContent =
            "All four offices have cleared this student. The signed QR clearance slip is ready.";
        } else {
          const parts = [cleared + " of " + total + " offices cleared"];
          if (holds) parts.push(holds + (holds === 1 ? " hold" : " holds"));
          if (pending)
            parts.push(pending + (pending === 1 ? " office" : " offices") + " pending review");
          summaryEl.textContent =
            parts.join(" · ") +
            ". Settle each hold with the office listed above before a QR slip can be issued.";
        }

        stepsEl.textContent = "";
        offices.forEach((office) => {
          const stateClass =
            office.status === "CLEARED"
              ? "is-cleared"
              : office.status === "HOLD"
                ? "is-hold"
                : "is-pending";
          const item = document.createElement("li");
          item.className = "progress-step " + stateClass;

          const dot = document.createElement("span");
          dot.className = "progress-step-dot";
          dot.setAttribute("aria-hidden", "true");

          const name = document.createElement("span");
          name.className = "progress-step-name";
          name.textContent = office.name;

          const state = document.createElement("span");
          state.className = "progress-step-state";
          state.textContent = progressStatusLabel(office.status);

          item.append(dot, name, state);
          stepsEl.appendChild(item);
        });

        panel.hidden = false;
      }

      function resetClearanceProgress() {
        const panel = document.getElementById("clearanceProgress");
        const track = document.getElementById("progressTrack");
        const fill = document.getElementById("progressFill");
        const percentEl = document.getElementById("progressPercent");
        const summaryEl = document.getElementById("progressSummary");
        const stepsEl = document.getElementById("progressSteps");
        if (panel) {
          panel.hidden = true;
          panel.classList.remove("is-complete", "has-holds");
        }
        if (fill) fill.style.width = "0%";
        if (percentEl) percentEl.textContent = "0%";
        if (track) {
          track.setAttribute("aria-valuenow", "0");
          track.setAttribute("aria-valuetext", "No office has cleared yet");
        }
        if (summaryEl) summaryEl.textContent = "No clearance data loaded yet.";
        if (stepsEl) stepsEl.textContent = "";
      }

      // --- TAB 1: SEARCH STUDENT & RENDER CERTIFICATE ---
      async function searchStudent(e) {
        if (e) e.preventDefault();
        const studentId = document
          .getElementById("searchStudentId")
          .value.trim();
        const authFactor = document
          .getElementById("searchAuthFactor")
          ? document.getElementById("searchAuthFactor").value.trim()
          : "";
        if (!studentId || !authFactor) return;

        // Never leave a previous student's progress bar on screen.
        resetClearanceProgress();

        try {
          const headers = { "X-Identity-Factor": authFactor };
          const otpToken = sessionStorage.getItem("dnsc_otp_token");
          if (otpToken) headers["X-OTP-Token"] = otpToken;
          const res = await fetch(
            `/clearance/status/${encodeURIComponent(studentId)}`,
            { headers },
          );
          if (!res.ok) {
            const err = await res.json();
            alert(err.detail || "Student record not found.");
            return;
          }
          const data = await res.json();
          setShown(document.getElementById("studentDetailsCard"), "block");
          document.getElementById("stuName").innerText = data.full_name || data.name || data.student_id;
          document.getElementById("stuId").innerText = data.student_id;
          document.getElementById("stuMasked").innerText = data.masked_id || ("***" + data.student_id.slice(-4));
          document.getElementById("stuProg").innerText = data.program || "N/A";
          document.getElementById("stuYear").innerText =
            `Year ${data.year_level || 1}`;
          document.getElementById("slaTarget").innerText =
            data.target_completion_date || data.clearance_deadline || "N/A";
          document.getElementById("slaDays").innerText =
            data.business_days_remaining ?? 10;

          // Populate Print Slip Fields
          document.getElementById("printName").innerText = data.full_name || data.name || data.student_id;
          document.getElementById("printId").innerText = data.student_id;
          document.getElementById("printMasked").innerText = data.masked_id || ("***" + data.student_id.slice(-4));
          document.getElementById("printProg").innerText = data.program || "N/A";
          document.getElementById("printYear").innerText =
            `Year ${data.year_level || 1}`;
          document.getElementById("printDate").innerText =
            new Date().toLocaleDateString("en-US", {
              year: "numeric",
              month: "long",
              day: "numeric",
            });

          const isCleared = !!(data.is_cleared || data.is_fully_cleared || data.is_overall_cleared || data.status === "CLEARED");
          const badge = document.getElementById("stuOverallBadge");
          const printBtn = document.getElementById("printBtn");
          const adminClearBtn = document.getElementById("adminClearBtn");

          if (isCleared) {
            badge.className = "badge badge-success";
            badge.innerText = "FULLY CLEARED";
            printBtn.className = "btn btn-success btn-sm";
            printBtn.innerHTML = "Print Official Certificate";
            document.getElementById("printDocTitle").innerText =
              "OFFICIAL CERTIFICATE OF CLEARANCE";
            document.getElementById("printStatusNotice").innerHTML =
              "<strong>Official Clearance Status:</strong> FULLY CLEARED — The student has satisfactorily satisfied all obligations across the Office of the Registrar, College Library, Accounting Office, and Office of Student Affairs.";
            if (adminClearBtn) setShown(adminClearBtn, "none");
          } else {
            badge.className = "badge badge-danger";
            badge.innerText = "CLEARANCE HOLD";
            printBtn.className = "btn btn-gold btn-sm";
            printBtn.innerHTML = "Print Deficiency Slip";
            document.getElementById("printDocTitle").innerText =
              "OFFICIAL CLEARANCE STATUS & DEFICIENCY REPORT";
            document.getElementById("printStatusNotice").innerHTML =
              "<strong>Official Clearance Status:</strong> CLEARANCE HOLD / PENDING OBLIGATIONS — The student has active deficiencies or pending reviews with the offices itemized below.";
            if (adminClearBtn && currentAuth && currentAuth.isAdmin) {
              setShown(adminClearBtn, "inline-flex");
            }
          }

          const officesList = data.offices || data.clearances || [];
          renderClearanceProgress(officesList);

          // Populate Web Table
          const tbody = document.getElementById("studentOfficeTableBody");
          tbody.innerHTML = "";
          officesList.forEach((off) => {
            const st = off.status || "PENDING";
            const stBadge =
              st === "CLEARED"
                ? '<span class="badge badge-success">CLEARED</span>'
                : st === "HOLD"
                  ? '<span class="badge badge-danger">HOLD</span>'
                  : '<span class="badge badge-warning">PENDING</span>';
            const desc = off.hold_reason || off.reason || off.remarks || (st === "CLEARED" ? "Obligations satisfied" : "Pending action");
            const clearedBy = off.cleared_by || (st === "CLEARED" ? "Authorized Staff" : "—");
            const clearedAt = off.cleared_at || off.updated_at;
            const clearedAtDisplay = clearedAt ? new Date(clearedAt).toLocaleString() : "—";

            tbody.innerHTML += `
          <tr>
            <td><strong>${escapeHtml(off.office)}</strong></td>
            <td>${stBadge}</td>
            <td class="${st === "HOLD" ? "u-text-danger" : "u-text-muted"}">${escapeHtml(desc)}</td>
            <td>${escapeHtml(clearedBy)}</td>
            <td>${escapeHtml(clearedAtDisplay)}</td>
          </tr>
        `;
          });

          // Populate Print Table
          const printTbody = document.getElementById("printTableBody");
          printTbody.innerHTML = "";
          officesList.forEach((off) => {
            const st = off.status || "PENDING";
            const desc = off.hold_reason || off.reason || off.remarks || (st === "CLEARED" ? "Cleared by Authorized Staff" : "Pending action");
            const clearedAt = off.cleared_at || off.updated_at;
            const dateDisplay = clearedAt ? new Date(clearedAt).toLocaleDateString() : new Date().toLocaleDateString();

            printTbody.innerHTML += `
          <tr>
            <td class="u-border-1px-solid-000 u-p-6px">${escapeHtml(off.office)}</td>
            <td class="u-border-1px-solid-000 u-p-6px u-ta-center u-fw-bold">${escapeHtml(st)}</td>
            <td class="u-border-1px-solid-000 u-p-6px">${escapeHtml(desc)}</td>
            <td class="u-border-1px-solid-000 u-p-6px">${escapeHtml(dateDisplay)}</td>
          </tr>
        `;
          });

          // Render Dynamic QR Codes
          const qrToken = data.clearance_slip_token || data.clearance_token;
          const qrContainer = document.getElementById("qrContainer");
          const qrcodeDiv = document.getElementById("qrcode");
          const printQRDiv = document.getElementById("printQR");
          const printQRLabel = document.getElementById("printQRLabel");
          qrcodeDiv.innerHTML = "";
          printQRDiv.innerHTML = "";
          if (isCleared && qrToken) {
            lastGeneratedToken = qrToken;
            setShown(qrContainer, "block");
            document.getElementById("jwtTokenDisplay").innerText = qrToken;
            printQRLabel.innerText = "Scan to Cryptographically Verify";
            ensureQRCodeLoaded()
              .then(() => {
                new QRCode(qrcodeDiv, {
                  text: qrToken,
                  width: 175,
                  height: 175,
                  colorDark: "#145a32",
                  colorLight: "#ffffff",
                  correctLevel: QRCode.CorrectLevel.M,
                });
                new QRCode(printQRDiv, {
                  text: qrToken,
                  width: 100,
                  height: 100,
                  colorDark: "#000000",
                  colorLight: "#ffffff",
                  correctLevel: QRCode.CorrectLevel.M,
                });
              })
              .catch(() => {
                setShown(qrContainer, "none");
                printQRLabel.innerText =
                  "QR library unavailable — verify the slip with its token";
              });
          } else {
            setShown(qrContainer, "none");
            printQRDiv.innerHTML =
              '<span class="u-fs-9px u-text-888">QR REQUIRES FULL CLEARANCE</span>';
            printQRLabel.innerText = "Official QR Unissued (Pending Holds)";
          }
        } catch (err) {
          alert("Error querying student clearance: " + err.message);
        }
      }

      // --- DEMO FAST-CLEAR: 1-CLICK RESOLVE FOR PANEL ---
      async function adminFastClearStudent() {
        if (!currentAuth || !currentAuth.isAdmin) {
          alert(
            "Registrar Admin privileges required. Please log in as registrar_admin.",
          );
          openLoginModal("registrar_admin");
          return;
        }
        const studentId = document.getElementById("stuId").innerText;
        if (!studentId || studentId === "-") return;

        if (
          !confirm(
            `Perform administrative sign-off across all 4 offices for ${studentId}?`,
          )
        )
          return;

        try {
          const offices = ["REGISTRAR", "LIBRARY", "ACCOUNTING", "OSA"];
          for (const off of offices) {
            const res = await fetchWithSessionCheck(`/offices/${off}/sign-off`, {
              method: "POST",
              headers: {
                "Content-Type": "application/json",
                Authorization:
                  "Bearer " + currentAuth.token,
              },
              body: JSON.stringify({
                student_id: studentId,
                remarks: "Administrative clearance sign-off",
              }),
            });
            if (!res.ok) {
              let detail = `HTTP ${res.status}`;
              try {
                const err = await res.json();
                detail = err.detail || detail;
              } catch (_parseErr) {
                // Keep the status code when the error body is not JSON.
              }
              throw new Error(`${off} sign-off failed: ${detail}`);
            }
          }
          alert(
            `Student ${studentId} cleared across all 4 offices! Reloading clearance certificate...`,
          );
          searchStudent();
        } catch (e) {
          alert("Fast-Clear Error: " + e.message);
        }
      }

      // --- TAB 2: OFFICE QUEUE & SIGN-OFF ---
      let queuePollInterval = null;
      let autoPollEnabled = true;

      function toggleAutoPoll(enabled) {
        autoPollEnabled = enabled;
        const lastUpdated = document.getElementById("queueLastUpdated");
        if (!enabled) {
          if (queuePollInterval) {
            clearInterval(queuePollInterval);
            queuePollInterval = null;
          }
          if (lastUpdated) lastUpdated.innerText = "Paused";
        } else {
          if (lastUpdated) lastUpdated.innerText = "Active";
          if (
            !queuePollInterval &&
            document
              .getElementById("tab-offices")
              .classList.contains("active") &&
            currentAuth
          ) {
            queuePollInterval = setInterval(() => {
              if (
                autoPollEnabled &&
                document
                  .getElementById("tab-offices")
                  .classList.contains("active") &&
                currentAuth
              ) {
                loadOfficeQueue();
              }
            }, 15000);
          }
        }
      }

      async function loadOfficeQueue(isManual = false) {
        if (!currentAuth) return;
        const office = document.getElementById("officeSelect").value;
        const msg = document.getElementById("officeMsg");
        const tbody = document.getElementById("officeQueueTbody");
        const lastUpdated = document.getElementById("queueLastUpdated");
        const refreshBtn = document.getElementById("btnRefreshQueue");

        if (msg && isManual) msg.innerHTML = "";
        if (refreshBtn && isManual) {
          refreshBtn.disabled = true;
          refreshBtn.innerText = "Syncing...";
        }

        try {
          const res = await fetchWithSessionCheck(`/offices/${office}/queue`, {
            headers: {
              Authorization:
                "Bearer " + currentAuth.token,
            },
          });
          if (!res.ok) {
            const err = await res.json();
            throw new Error(err.detail || "Failed to load queue");
          }

          const raw = await res.json();
          const items = Array.isArray(raw) ? raw : raw.items || [];

          document.getElementById("queueCountBadge").innerText =
            `${items.length} pending`;
          tbody.innerHTML = "";

          if (items.length === 0) {
            tbody.innerHTML = `<tr><td class="u-ta-center u-text-success u-p-15rem" colspan="6">All student clearance obligations are cleared for ${escapeHtml(office)}!</td></tr>`;
          } else {
            items.forEach((row) => {
              const holdDetailsHtml = formatQueueHoldDetails(office, row.hold_reason);
              const balanceHtml = formatQueueBalance(row.amount_due);
              tbody.innerHTML += `
            <tr>
              <td><strong>${escapeHtml(row.student_id)}</strong></td>
              <td><strong>${escapeHtml(row.student_name)}</strong></td>
              <td><span class="badge u-bg-e2e8f0 u-text-1e293b u-fw-600">${escapeHtml(row.program)}</span></td>
              <td>${holdDetailsHtml}</td>
              <td>${balanceHtml}</td>
              <td>
                <button class="btn btn-success btn-sm" data-action="sign-off" data-student-id="${escapeHtml(row.student_id)}">Sign-Off</button>
              </td>
            </tr>
          `;
            });
          }

          if (lastUpdated) {
            const now = new Date();
            const timeStr = now.toLocaleTimeString([], {
              hour: "2-digit",
              minute: "2-digit",
              second: "2-digit",
            });
            lastUpdated.innerText = autoPollEnabled
              ? `Updated: ${timeStr}`
              : "Paused";
          }
        } catch (err) {
          if (msg)
            msg.innerHTML = `<div class="alert alert-danger">${escapeHtml(err.message)}</div>`;
          tbody.innerHTML = `<tr><td class="u-ta-center u-text-danger" colspan="6">Error loading office queue.</td></tr>`;
        } finally {
          if (refreshBtn) {
            refreshBtn.disabled = false;
            refreshBtn.innerText = "Refresh Queue";
          }
          filterQueueTable();
        }
      }

      async function signOffStudent(studentId) {
        if (!currentAuth) return;
        const office = document.getElementById("officeSelect").value;
        const remarks = prompt(
          `Enter official sign-off remarks for Student ${studentId}:`,
          "Obligations satisfied and cleared by staff",
        );
        if (remarks === null) return;

        try {
          const res = await fetchWithSessionCheck(`/offices/${office}/sign-off`, {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Authorization:
                "Bearer " + currentAuth.token,
            },
            body: JSON.stringify({
              student_id: studentId,
              remarks: remarks || "Cleared",
            }),
          });
          if (!res.ok) {
            const err = await res.json();
            throw new Error(err.detail || "Sign-off failed");
          }
          alert(`Student ${studentId} cleared successfully in ${office}!`);
          loadOfficeQueue();
        } catch (err) {
          alert("Sign-off Error: " + err.message);
        }
      }

      // --- TAB 3: VERIFY SLIP & TAMPER SIMULATOR ---
      function loadLastGeneratedToken() {
        if (lastGeneratedToken) {
          document.getElementById("verifyTokenInput").value =
            lastGeneratedToken;
        } else {
          alert(
            "No slip generated in this session yet. Look up a fully cleared student in Tab 1 first!",
          );
        }
      }

      async function verifySlip(e) {
        if (e) e.preventDefault();
        const token = document.getElementById("verifyTokenInput").value.trim();
        const card = document.getElementById("verifyResultCard");
        const alertDiv = document.getElementById("verifyAlert");
        const detailsDiv = document.getElementById("verifyDetails");
        const tamperSec = document.getElementById("tamperSection");
        if (!token) return;

        try {
          const res = await fetch("/verify-slip", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ token: token }),
          });

          setShown(card, "block");
          if (res.status === 200) {
            const data = await res.json();
            lastVerifiedStudentId = data.student_id || (data.claims && data.claims.sub) || "";
            alertDiv.innerHTML = `<div class="alert alert-success"><strong>VALID & AUTHENTIC CERTIFICATE</strong>: ${escapeHtml(data.message)}</div>`;
            detailsDiv.innerHTML = `
          <div class="u-bg-f8fafc u-p-1rem u-radius-6px u-border-1px-solid-e2e8f0">
            <p><strong>Student Name:</strong> ${escapeHtml(data.student_name)}</p>
            <p><strong>Student ID:</strong> ${escapeHtml(data.student_id)} (${escapeHtml(data.masked_id)})</p>
            <p><strong>Program Code:</strong> ${escapeHtml(data.program)}</p>
            <p><strong>Issued At:</strong> ${escapeHtml(new Date(data.issued_at).toLocaleString())}</p>
            <p><strong>Expires At:</strong> ${escapeHtml(new Date(data.expires_at).toLocaleString())}</p>
            <p class="u-mt-05rem"><strong>DB State Fingerprint (SHA-256):</strong> <code class="u-break-all">${escapeHtml(data.state_fingerprint)}</code></p>
          </div>
        `;
            // The tamper demo performs an authenticated sign-off; keep it
            // hidden from public/guest verifiers so it cannot throw on a null
            // bearer token.
            setShown(tamperSec, currentAuth ? "block" : "none");
          } else if (res.status === 409) {
            const err = await res.json();
            alertDiv.innerHTML = `<div class="alert alert-danger"><strong>REVOKED / COMPROMISED (409 Conflict)</strong>: ${escapeHtml(err.detail)}</div>`;
            detailsDiv.innerHTML = `<p class="u-text-danger u-fs-09rem">The cryptographic slip is genuine, but the live database state has changed since issuance (e.g., hold added or clearance modified).</p>`;
            setShown(tamperSec, "none");
          } else {
            const err = await res.json();
            alertDiv.innerHTML = `<div class="alert alert-danger"><strong>VERIFICATION REJECTED</strong>: ${escapeHtml(err.detail || "Invalid cryptographic token")}</div>`;
            detailsDiv.innerHTML = "";
            setShown(tamperSec, "none");
          }
        } catch (err) {
          setShown(card, "block");
          alertDiv.innerHTML = `<div class="alert alert-danger">Network Error: ${escapeHtml(err.message)}</div>`;
        }
      }

      async function simulateTamperRevocation() {
        if (!currentAuth) {
          alert("Staff authentication is required to simulate a hold.");
          openLoginModal();
          return;
        }
        if (!lastVerifiedStudentId) return;
        if (
          !confirm(
            `Simulate introducing an uncleared Library hold for ${lastVerifiedStudentId}? This will prove live 409 revocation to your panel.`,
          )
        )
          return;

        try {
          const res = await fetchWithSessionCheck(`/offices/LIBRARY/sign-off`, {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              Authorization: "Bearer " + currentAuth.token,
            },
            body: JSON.stringify({
              student_id: lastVerifiedStudentId,
              status: "HOLD",
              remarks: "Unreturned Physics Lab Manual (Demo Revocation)",
            }),
          });
          if (!res.ok) {
            let detail = `HTTP ${res.status}`;
            try {
              const err = await res.json();
              detail = err.detail || detail;
            } catch (_parseErr) {
              // Keep the status code when the error body is not JSON.
            }
            throw new Error(detail);
          }
          alert(
            "Simulated hold added! Now re-verifying the exact same token to demonstrate instant 409 revocation.",
          );
          verifySlip();
        } catch (e) {
          alert("Tamper simulation error: " + e.message);
        }
      }

      // --- TAB 4: ADMIN TRIGGER & REPORTS ---
      async function triggerIngestion() {
        if (!currentAuth || !currentAuth.isAdmin) {
          alert("Registrar Admin privileges required.");
          return;
        }

        try {
          const res = await fetchWithSessionCheck("/admin/trigger-import", {
            method: "POST",
            headers: {
              Authorization:
                "Bearer " + currentAuth.token,
            },
          });
          if (!res.ok) {
            const err = await res.json();
            throw new Error(err.detail || "Admin authentication failed");
          }

          const data = await res.json();
          document.getElementById("statRegistrar").innerText =
            data.registrar?.synced ??
            data.registrar?.imported_count ??
            data.total_students ??
            0;
          document.getElementById("statLibrary").innerText =
            data.library?.records_processed ??
            data.library?.ingested ??
            data.total_library ??
            0;
          document.getElementById("statAccounting").innerText =
            data.accounting?.records_processed ??
            data.accounting?.ingested ??
            data.total_accounting ??
            0;
          document.getElementById("statHolds").innerText =
            data.total_holds !== undefined ? data.total_holds : 0;

          loadQuarantineLog();
          alert(
            "Ingestion pipeline successfully synchronized upstream Registrar, Library, and Accounting records!",
          );
        } catch (err) {
          alert("Ingestion Error: " + err.message);
        }
      }

            // --- QR CODE IMAGE FILE SCANNER ---
      async function handleQRImageUpload(event) {
        const file = event.target.files && event.target.files[0];
        if (file) processQRImageFile(file);
      }

      function handleQRDrop(event) {
        event.preventDefault();
        const dropZone = document.getElementById("qrDropZone");
        if (dropZone) dropZone.style.borderColor = "var(--primary)";
        const file = event.dataTransfer.files && event.dataTransfer.files[0];
        if (file) processQRImageFile(file);
      }

      async function processQRImageFile(file) {
        try {
          // The scanner library is lazy-loaded; fetch it before checking for
          // jsQR, otherwise only browsers with native BarcodeDetector decode.
          try {
            await ensureJsQRLoaded();
          } catch (loadErr) {
            console.warn("jsQR unavailable, trying BarcodeDetector:", loadErr);
          }
          const img = new Image();
          const reader = new FileReader();
          reader.onload = function (e) {
            img.onload = async function () {
              let qrDecodedText = null;

              // Method 1: Client-Side jsQR Engine (Canvas pixel buffer analysis)
              if (typeof jsQR !== "undefined") {
                try {
                  const canvas = document.createElement("canvas");
                  canvas.width = img.naturalWidth || img.width;
                  canvas.height = img.naturalHeight || img.height;
                  const ctx = canvas.getContext("2d", { willReadFrequently: true });
                  ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
                  const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
                  const code = jsQR(imageData.data, imageData.width, imageData.height, {
                    inversionAttempts: "dontInvert",
                  }) || jsQR(imageData.data, imageData.width, imageData.height, {
                    inversionAttempts: "attemptBoth",
                  });
                  if (code && code.data && code.data.trim()) {
                    qrDecodedText = code.data.trim();
                  }
                } catch (canvasErr) {
                  console.warn("jsQR Canvas scan warning:", canvasErr);
                }
              }

              // Method 2: Native BarcodeDetector Fallback
              if (!qrDecodedText && "BarcodeDetector" in window) {
                try {
                  const detector = new BarcodeDetector({ formats: ["qr_code"] });
                  const codes = await detector.detect(img);
                  if (codes.length > 0 && codes[0].rawValue && codes[0].rawValue.trim()) {
                    qrDecodedText = codes[0].rawValue.trim();
                  }
                } catch (detErr) {
                  console.warn("BarcodeDetector scan warning:", detErr);
                }
              }

              if (qrDecodedText) {
                const tokenInput = document.getElementById("verifyTokenInput");
                if (tokenInput) {
                  tokenInput.value = qrDecodedText;
                }
                verifySlip();
              } else {
                alert("Could not decode QR code from the uploaded image. Please ensure the QR code is clearly visible, or use 'Paste Last Generated Slip' / paste the token directly.");
              }
            };
            img.src = e.target.result;
          };
          reader.readAsDataURL(file);
        } catch (err) {
          alert("Error processing QR image: " + err.message);
        }
      }

      // --- HUMAN-FRIENDLY QUARANTINE RECORD & SOURCE FORMATTER ---
      function formatAnomalyReason(reason) {
        if (!reason) return '<span class="u-text-muted">—</span>';
        const r = String(reason);
        let category = "Validation Error";
        let summary = r;
        
        if (r.includes("Input should be greater than or equal to 0.00") || r.includes("negative")) {
          category = "Negative Fine Anomaly";
          summary = "Corrupted ledger entry: Unpaid fine amount cannot be negative (PHP < 0.00).";
        } else if (r.includes("String should match pattern '^\d{4}-\d{5}$'") || r.includes("Malformed") || r.includes("student_id") || r.includes("student_no")) {
          category = "Malformed Student ID";
          summary = "Student ID violates institutional 9-digit format standard (YYYY-NNNNN).";
        } else if (r.includes("format") && (r.includes("LASTNAME") || r.includes("comma"))) {
          category = "Name Format Violation";
          summary = "Student name missing mandatory 'LASTNAME, FIRSTNAME M.' comma-separated structure.";
        } else if (r.includes("program code") || r.includes("BSHM") || r.includes("Unknown Program")) {
          category = "Unregistered Program Code";
          summary = "Program code does not exist in DNSC Curricular Registry.";
        } else if (r.includes("month must be in 1..12") || r.includes("month 13") || r.includes("date")) {
          category = "Corrupted Date / Month 13 Trap";
          summary = "Invalid calendar date detected (synthetic month index out of bounds).";
        } else if (r.includes("could not convert string to float") || r.includes("Non-numeric") || r.includes("float")) {
          category = "Ledger Data Type Mismatch";
          summary = "Corrupted financial ledger: Non-numeric alphabetic value injected in monetary field.";
        } else if (r.includes("Golden Record") || r.includes("not in Registrar")) {
          category = "Golden Record Violation";
          summary = "Ghost record detected: Student ID not found in Master Registrar student database.";
        } else if (r.includes("LOA") || r.includes("Leave of Absence")) {
          category = "LOA Administrative Hold";
          summary = "Academic clearance withheld: Student is officially on Leave of Absence.";
        }
        
        return `<div class="u-fs-083rem u-lh-14">
          <div class="u-mb-4px">
            <span class="badge u-bg-fef2f2 u-text-991b1b u-border-1px-solid-fecaca u-fw-700 u-fs-075rem">[${escapeHtml(category)}]</span>
          </div>
          <div class="u-fw-600 u-text-dark u-mb-2px">${escapeHtml(summary)}</div>
          <details class="u-mt-3px u-fs-075rem u-text-muted">
            <summary class="u-pointer u-td-underline">Technical trace</summary>
            <code class="u-bg-f1f5f9 u-p-4px-6px u-radius-4px u-mt-2px u-break-all u-d-block">${escapeHtml(r)}</code>
          </details>
        </div>`;
      }

      function formatQueueHoldDetails(office, holdReason) {
        if (!holdReason) return '<span class="u-text-muted">No active deficiency</span>';
        const str = String(holdReason);
        let html = '<div class="u-fs-085rem u-lh-14">';
        
        // Library Hold parsing
        if (office === "LIBRARY" || str.includes("Books:") || str.includes("Cards:")) {
          const booksMatch = str.match(/Books:\s*(\d+)/i);
          const finesMatch = str.match(/Fines:\s*(PHP\s*[0-9,]+(?:\.[0-9]{2})?)/i);
          const cardsMatch = str.match(/Cards:\s*([^)]+)/i);
          
          const bookCount = booksMatch ? parseInt(booksMatch[1]) : 0;
          const fineText = finesMatch ? finesMatch[1] : null;
          const cards = cardsMatch ? cardsMatch[1].trim() : null;
          
          if (bookCount > 0) {
            html += `<div class="u-mb-3px"><span class="badge u-bg-fee2e2 u-text-991b1b u-border-1px-solid-fecaca u-fw-700">${bookCount} Unreturned Circulation Material${bookCount > 1 ? 's' : ''}</span></div>`;
          }
          if (fineText && !fineText.includes("0.00")) {
            html += `<div class="u-mb-3px"><span class="badge u-bg-fef3c7 u-text-92400e u-border-1px-solid-fde68a">Assessed Fines: ${escapeHtml(fineText)}</span></div>`;
          }
          if (cards) {
            html += `<div class="u-text-muted u-fs-078rem">Verified Library Card: <strong class="u-text-primary">${escapeHtml(cards)}</strong></div>`;
          }
          if (bookCount === 0 && (!fineText || fineText.includes("0.00")) && !cards) {
            html += `<span class="u-text-dark">${escapeHtml(str)}</span>`;
          }
        } else if (office === "ACCOUNTING" || str.includes("Term:") || str.includes("Balance:")) {
          const balMatch = str.match(/Balance:\s*(PHP\s*[0-9,]+(?:\.[0-9]{2})?)/i);
          const termMatch = str.match(/Term:\s*([^)]+)/i);
          const balText = balMatch ? balMatch[1] : null;
          const termText = termMatch ? termMatch[1].trim() : null;
          
          if (balText) {
            html += `<div class="u-mb-3px"><strong class="u-text-danger">Outstanding Ledger Balance: ${escapeHtml(balText)}</strong></div>`;
          }
          if (termText) {
            html += `<div><span class="badge u-bg-f1f5f9 u-text-334155 u-border-1px-solid-cbd5e1">Billing Term: ${escapeHtml(termText)}</span></div>`;
          }
          if (!balText && !termText) {
            html += `<span class="u-text-dark">${escapeHtml(str)}</span>`;
          }
        } else {
          // Registrar / OSA holds
          html += `<div class="u-text-danger u-fw-600">${escapeHtml(str)}</div>`;
        }
        
        html += '</div>';
        return html;
      }

      function formatQueueBalance(amountDue) {
        const val = parseFloat(amountDue || 0);
        if (val > 0) {
          return `<div class="u-fw-700 u-text-danger u-fs-092rem">PHP ${val.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}</div>
                  <div class="u-fs-072rem u-text-danger u-tt-uppercase u-fw-600">Due Required</div>`;
        } else {
          return `<div class="u-fw-600 u-text-success u-fs-085rem">PHP 0.00</div>
                  <div class="u-fs-072rem u-text-muted u-tt-uppercase">Non-Monetary</div>`;
        }
      }

      function escapeHtml(str) {
        if (!str) return "";
        return String(str)
          .replace(/&/g, "&amp;")
          .replace(/</g, "&lt;")
          .replace(/>/g, "&gt;")
          .replace(/"/g, "&quot;")
          .replace(/'/g, "&#039;");
      }

      function formatQuarantineRecord(src, office) {
        if (!src) return '<span class="u-text-muted">—</span>';
        const s = String(src).trim();

        // Check if payload is JSON
        let data = null;
        if (s.startsWith("{") && s.endsWith("}")) {
          try {
            data = JSON.parse(s);
          } catch (e) {
            data = null;
          }
        }

        if (data && typeof data === "object") {
          // Parse specific fields depending on source
          const studentNo = data.student_no || data.StudentNo || data.student_id || "";
          const name = data.name || data.Name || data.full_name || "";
          const card = data.card || data.Card || "";
          const program = data.program || data.Program || "";
          const year = data.year_level || data.YearLevel || "";
          const email = data.email || data.Email || "";
          
          // Accounting specific fields
          const term = data.Term || data.term || "";
          const assessed = data.Assessed || data.assessed || "";
          const paid = data.Paid || data.paid || "";
          const balance = data.Balance || data.balance || "";
          
          // Library specific fields
          const fines = data.unpaid_fines !== undefined ? data.unpaid_fines : "";
          const unreturned = data.unreturned_books !== undefined ? data.unreturned_books : "";
          const lastBorrowed = data.last_borrowed || "";

          let html = '<div class="u-fs-085rem u-lh-14">';
          
          // Primary Identity Row
          html += '<div class="u-mb-4px">';
          if (name) {
            html += `<strong class="u-text-dark">${escapeHtml(name)}</strong>`;
          }
          if (studentNo) {
            html += ` <span class="badge u-bg-eef2f6 u-text-1e293b u-border-1px-solid-cbd5e1 u-fs-075rem">ID: ${escapeHtml(studentNo)}</span>`;
          }
          if (card) {
            html += ` <span class="badge u-bg-fef3c7 u-text-92400e u-border-1px-solid-fde68a u-fs-075rem">Card: ${escapeHtml(card)}</span>`;
          }
          html += '</div>';

          // Academic / Contact Details
          const metaItems = [];
          if (program) metaItems.push(`<strong>Program:</strong> ${escapeHtml(program)}${year ? ` (Year ${escapeHtml(year)})` : ""}`);
          if (email) metaItems.push(`<strong>Email:</strong> ${escapeHtml(email)}`);
          if (term) metaItems.push(`<strong>Term:</strong> ${escapeHtml(term)}`);
          
          if (metaItems.length > 0) {
            html += `<div class="u-text-muted u-fs-078rem u-mb-4px">${metaItems.join(" &bull; ")}</div>`;
          }

          // Financial or Obligation Flags
          const flags = [];
          if (fines !== "") {
            const isNegative = String(fines).includes("-");
            flags.push(`<strong>Fines:</strong> <span class="${isNegative ? 'u-text-danger u-fw-bold' : ''}">PHP ${escapeHtml(fines)}</span>`);
          }
          if (unreturned !== "") {
            flags.push(`<strong>Unreturned Books:</strong> ${escapeHtml(unreturned)}`);
          }
          if (lastBorrowed) {
            flags.push(`<strong>Last Borrowed:</strong> ${escapeHtml(lastBorrowed)}`);
          }
          if (assessed) {
            flags.push(`<strong>Assessed:</strong> PHP ${escapeHtml(assessed)}`);
          }
          if (paid) {
            const isNonNumeric = isNaN(Number(String(paid).replace(/,/g, '')));
            flags.push(`<strong>Paid:</strong> <span class="${isNonNumeric ? 'u-text-danger u-fw-bold' : ''}">PHP ${escapeHtml(paid)}</span>`);
          }

          if (flags.length > 0) {
            html += `<div class="u-bg-f8fafc u-bl-3px-solid-gold u-p-3px-6px u-fs-075rem u-mb-5px u-radius-0-4px-4px-0">${flags.join(" &nbsp;|&nbsp; ")}</div>`;
          }

          // Collapsible Raw IT Forensic View (NIST SP 800-92 Compliance)
          html += `<details class="u-mt-3px u-fs-072rem u-text-muted">
            <summary class="u-pointer u-text-primary u-td-underline">View Raw Forensic Payload</summary>
            <pre class="u-m-4px-0-0-0 u-p-4px-6px u-bg-f1f5f9 u-radius-4px u-ff-monospace u-ws-pre-wrap u-break-all u-fs-07rem u-text-334155">${escapeHtml(s)}</pre>
          </details>`;

          html += '</div>';
          return html;
        }

        // Non-JSON source (e.g. raw filename or formatted string)
        if (s.includes("library_export") || s.toLowerCase().includes(".xml")) {
          return `<span class="badge u-bg-e8f5e9 u-text-145a32 u-border-1px-solid-c8e6c9">Library XML</span> <code class="u-fs-075rem">${escapeHtml(s)}</code>`;
        }
        if (s.includes("accounting_balances") || s.toLowerCase().includes(".csv")) {
          return `<span class="badge u-bg-e0f2fe u-text-0369a1 u-border-1px-solid-bae6fd">Accounting CSV</span> <code class="u-fs-075rem">${escapeHtml(s)}</code>`;
        }
        return `<code class="u-fs-08rem">${escapeHtml(s)}</code>`;
      }

      async function loadQuarantineLog() {
        if (!currentAuth || !currentAuth.isAdmin) return;
        try {
          const res = await fetchWithSessionCheck("/admin/quarantine-log", {
            headers: {
              Authorization:
                "Bearer " + currentAuth.token,
            },
          });
          if (!res.ok) return;
          const data = await res.json();
          const tbody = document.getElementById("quarantineTbody");
          if (!tbody) return;
          tbody.innerHTML = "";
          if (!data || data.length === 0) {
            tbody.innerHTML =
              '<tr><td class="u-ta-center u-text-muted" colspan="5">No rejections logged.</td></tr>';
            return;
          }
          data.forEach((r) => {
            const formattedRecord = formatQuarantineRecord(r.source_identifier, r.office);
            const formattedDate = r.created_at ? new Date(r.created_at).toLocaleString('en-US', { year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' }) : "—";
            tbody.innerHTML += `
          <tr>
            <td class="u-fw-600 u-text-muted">${r.id}</td>
            <td><span class="badge badge-warning">${escapeHtml(r.office)}</span></td>
            <td>${formattedRecord}</td>
            <td>${formatAnomalyReason(r.rejection_reason)}</td>
            <td class="u-fs-08rem u-text-muted">${formattedDate}</td>
          </tr>
        `;
          });
        } catch (e) {
          console.error(e);
        }
      }

      function filenameFromDisposition(disposition, fallbackName) {
        if (!disposition) return fallbackName;
        const match = /filename\*?=(?:UTF-8'')?"?([^";]+)"?/i.exec(disposition);
        if (!match || !match[1]) return fallbackName;
        const raw = match[1].trim();
        try {
          return decodeURIComponent(raw);
        } catch (e) {
          return raw;
        }
      }

      function exportReport(fmt) {
        if (!currentAuth) {
          alert("Staff authentication required to export summary reports.");
          return;
        }
        fetchWithSessionCheck(`/reports/clearance-summary?format=${encodeURIComponent(fmt)}`, {
          headers: {
            Authorization:
              "Bearer " + currentAuth.token
          }
        })
          .then(async (res) => {
            if (!res.ok) throw new Error("Export failed with status " + res.status);
            return {
              blob: await res.blob(),
              disposition: res.headers.get("Content-Disposition"),
              fallback: res.headers.get("X-Report-Fallback"),
              contentType: res.headers.get("Content-Type") || "",
            };
          })
          .then(({ blob, disposition, fallback, contentType }) => {
            let downloadName = filenameFromDisposition(
              disposition,
              `dnsc_clearance_summary.${fmt}`,
            );
            if (fallback === "csv" && /csv/i.test(contentType)) {
              // The API produced a CSV safety copy because the PDF build failed.
              downloadName = downloadName.replace(/\.pdf$/i, ".csv");
              const notice =
                "PDF export is temporarily unavailable, so a CSV copy of the report was downloaded instead.";
              if (typeof showReactiveToast === "function") {
                showReactiveToast(notice, "warning");
              } else {
                alert(notice);
              }
            }
            const url = window.URL.createObjectURL(blob);
            const a = document.createElement("a");
            a.href = url;
            a.download = downloadName;
            document.body.appendChild(a);
            a.click();
            a.remove();
            window.URL.revokeObjectURL(url);
          })
          .catch(err => alert("Download Error: " + err.message));
      }

      window.addEventListener("DOMContentLoaded", () => {
        checkSession();
      });

;

(function () {
        // Ensure any button displaying "Logout" or "Log Out" is styled Red.
        function enforceLogoutButtonStyle() {
          document.querySelectorAll("button, .btn").forEach((btn) => {
            const txt = (btn.textContent || "").trim().toLowerCase();
            if (txt === "logout" || txt === "log out") {
              btn.classList.add("btn-logout");
              btn.style.setProperty("background-color", "#a92219", "important");
              btn.style.setProperty("color", "#ffffff", "important");
              btn.style.setProperty("border-color", "#78140d", "important");

            } else if (btn.classList.contains("btn-logout")) {
              btn.classList.remove("btn-logout");
              btn.style.removeProperty("background-color");
              btn.style.removeProperty("color");
              btn.style.removeProperty("border-color");
            }
          });
        }

        document.addEventListener("DOMContentLoaded", enforceLogoutButtonStyle);
        const observer = new MutationObserver(enforceLogoutButtonStyle);
        observer.observe(document.documentElement, {
          childList: true,
          subtree: true,
          characterData: true,
        });
      })();

;

function filterQueueTable() {
        const input = document.getElementById("queueSearchInput");
        if (!input) return;
        const query = (input.value || "").trim().toLowerCase();
        const rows = document.querySelectorAll("#officeQueueTbody tr");
        let visibleCount = 0;
        let totalCount = 0;

        rows.forEach((row) => {
          if (row.cells.length <= 1) return;
          totalCount++;
          const text = row.textContent.toLowerCase();
          if (!query || text.includes(query)) {
            setShown(row, "");
            visibleCount++;
          } else {
            setShown(row, "none");
          }
        });

        const badge = document.getElementById("queueCountBadge");
        if (badge && totalCount > 0) {
          badge.innerText = query
            ? `${visibleCount} of ${totalCount} matching`
            : `${totalCount} pending`;
        }
      }

      // --- SPA UX: Graceful 401 session expiry, Esc modal close, & hash routing ---
      // Staff-authenticated requests share this wrapper so an expired/revoked
      // bearer token consistently clears client session state and reopens the
      // login modal instead of surfacing a raw 401 error alert.
      async function fetchWithSessionCheck(url, options) {
        const res = await fetch(url, options);
        if (res.status === 401) {
          handleSessionExpired();
          throw new Error("Session expired — please sign in again.");
        }
        return res;
      }

      function handleSessionExpired() {
        currentAuth = null;
        sessionStorage.removeItem("dnsc_auth");
        if (queuePollInterval) {
          clearInterval(queuePollInterval);
          queuePollInterval = null;
        }
        if (typeof updateSessionUI === "function") updateSessionUI();
        if (typeof showReactiveToast === "function") {
          showReactiveToast("Session expired — please sign in again.", "warning");
        }
        if (typeof openLoginModal === "function") openLoginModal();
      }

      document.addEventListener("keydown", (ev) => {
        if (ev.key === "Escape") {
          document.querySelectorAll(".modal.active, .modal-overlay.active").forEach((m) => {
            m.classList.remove("active");
          });
        }
      });

      window.addEventListener("DOMContentLoaded", () => {
        const hashTab = (window.location.hash || "").replace("#", "");
        if (hashTab && document.getElementById(hashTab)) {
          showTab(hashTab);
        }
      });

      window.addEventListener("hashchange", () => {
        const hashTab = (window.location.hash || "").replace("#", "");
        if (hashTab && document.getElementById(hashTab)) {
          showTab(hashTab);
        }
      });

      // --- STUDENT EMAIL OTP UI ---
      async function requestEmailOtp() {
        const sid = (document.getElementById("otpStudentId")?.value || "").trim();
        const msg = document.getElementById("otpStatusMsg");
        const btn = document.getElementById("requestOtpBtn");
        if (!sid) {
          if (msg) msg.innerText = "Please enter your Student ID first.";
          return;
        }
        if (btn) btn.setAttribute("aria-busy", "true");
        try {
          const resp = await fetch("/students/request-otp", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ student_id: sid }),
          });
          const data = await resp.json();
          if (msg) {
            msg.innerText = resp.ok
              ? (data.message || "Verification code sent.")
              : (data.detail || "Unable to send verification code.");
          }
        } catch (_err) {
          if (msg) msg.innerText = "Network error while requesting verification code.";
        } finally {
          if (btn) btn.removeAttribute("aria-busy");
        }
      }

      async function verifyEmailOtp() {
        const sid = (document.getElementById("otpStudentId")?.value || "").trim();
        const code = (document.getElementById("otpCodeInput")?.value || "").trim();
        const msg = document.getElementById("otpStatusMsg");
        const btn = document.getElementById("verifyOtpBtn");
        if (!sid || code.length !== 6) {
          if (msg) msg.innerText = "Enter your Student ID and the 6-digit code.";
          return;
        }
        if (btn) btn.setAttribute("aria-busy", "true");
        try {
          const resp = await fetch("/students/verify-otp", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ student_id: sid, code }),
          });
          const data = await resp.json();
          if (resp.ok && data.otp_token) {
            sessionStorage.setItem("dnsc_otp_token", data.otp_token);
          } else {
            sessionStorage.removeItem("dnsc_otp_token");
          }
          if (msg) {
            msg.innerText = resp.ok
              ? "Email OTP verified successfully!"
              : (data.detail || "Invalid or expired verification code.");
          }
        } catch (_err) {
          if (msg) msg.innerText = "Network error while verifying code.";
        } finally {
          if (btn) btn.removeAttribute("aria-busy");
        }
      }

// --- EVENT DELEGATION -------------------------------------------------------
// index.html carries no inline on* handlers, so the Content-Security-Policy
// can run with script-src 'self' and no 'unsafe-inline'. Each interactive
// element declares intent with a data-*-action attribute and one listener per
// event type dispatches it here.
const CLICK_ACTIONS = {
  "toggle-user-menu": (_el, event) => toggleUserDropdown(event),
  "user-menu-action": () => handleDropdownAction(),
  "show-tab": (el, event) => showTab(el.dataset.tab, event),
  "print": () => window.print(),
  "fast-clear": () => adminFastClearStudent(),
  "open-login": (el) => openLoginModal(el.dataset.role || ""),
  "close-login": () => closeLoginModal(),
  "refresh-queue": () => loadOfficeQueue(true),
  "clear-queue-search": () => {
    const input = document.getElementById("queueSearchInput");
    if (input) input.value = "";
    filterQueueTable();
  },
  "pick-qr-image": (_el, event) => {
    // Ignore the file input's own bubbled click so opening the picker cannot
    // re-enter this handler.
    if (event.target && event.target.id === "qrImageInput") return;
    const input = document.getElementById("qrImageInput");
    if (input) input.click();
  },
  "load-last-token": () => loadLastGeneratedToken(),
  "simulate-tamper": () => simulateTamperRevocation(),
  "ingest": () => triggerIngestion(),
  "export-report": (el) => exportReport(el.dataset.format),
  "request-otp": () => requestEmailOtp(),
  "verify-otp": () => verifyEmailOtp(),
  "sign-off": (el) => signOffStudent(el.dataset.studentId),
};

const CHANGE_ACTIONS = {
  "reload-queue": () => loadOfficeQueue(),
  "toggle-autopoll": (el) => toggleAutoPoll(el.checked),
  "qr-upload": (_el, event) => handleQRImageUpload(event),
  "quick-fill": () => handleQuickFill(),
};

const INPUT_ACTIONS = {
  "filter-queue": () => filterQueueTable(),
};

const SUBMIT_ACTIONS = {
  "search-student": (_el, event) => searchStudent(event),
  "verify-slip": (_el, event) => verifySlip(event),
  "login": (_el, event) => handleLoginSubmit(event),
};

function dispatchDelegated(event, attribute, actions) {
  const origin = event.target;
  if (!origin || typeof origin.closest !== "function") return;
  const el = origin.closest(`[${attribute}]`);
  if (!el) return;
  const handler = actions[el.getAttribute(attribute)];
  if (handler) handler(el, event);
}

document.addEventListener("click", (event) =>
  dispatchDelegated(event, "data-action", CLICK_ACTIONS),
);
document.addEventListener("change", (event) =>
  dispatchDelegated(event, "data-change-action", CHANGE_ACTIONS),
);
document.addEventListener("input", (event) =>
  dispatchDelegated(event, "data-input-action", INPUT_ACTIONS),
);
document.addEventListener("submit", (event) =>
  dispatchDelegated(event, "data-submit-action", SUBMIT_ACTIONS),
);

// Drag-and-drop zone for QR images (no inline drag handlers in the markup).
document.addEventListener("dragover", (event) => {
  const zone = event.target.closest && event.target.closest("[data-dropzone]");
  if (!zone) return;
  event.preventDefault();
  zone.style.borderColor = "var(--gold)";
});
document.addEventListener("dragleave", (event) => {
  const zone = event.target.closest && event.target.closest("[data-dropzone]");
  if (!zone) return;
  zone.style.borderColor = "var(--primary)";
});
document.addEventListener("drop", (event) => {
  const zone = event.target.closest && event.target.closest("[data-dropzone]");
  if (!zone) return;
  handleQRDrop(event);
});
