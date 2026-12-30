/* Behavioural feature collector & per-session request signer.
 * Privacy rule: NEVER reads or stores event.key characters or typed passwords.
 * Only numeric timing/kinematic aggregates over fixed 15s windows leave the browser.
 * Threat-model note: Because the ephemeral signing secret lives in browser memory,
 * HMAC-SHA256 only binds requests to the session for replay/transit checks — it is
 * NOT a proof of human origin against a compromised browser or DevTools tampering.
 */
(function () {
  "use strict";

  const FEATURE_NAMES = [
    "cpm", "error_rate", "dwell_avg", "dwell_std", "dwell_median",
    "flight_avg", "flight_std", "flight_median", "dd_avg", "rhythm_cv",
    "click_dwell_avg", "click_interval_avg", "double_click_count",
    "mouse_velocity_avg", "mouse_velocity_std", "mouse_straightness",
  ];

  function mean(arr) {
    if (!arr.length) return 0;
    return arr.reduce((a, b) => a + b, 0) / arr.length;
  }

  function stdDev(arr) {
    if (arr.length < 2) return 0;
    const m = mean(arr);
    const variance = arr.reduce((s, v) => s + (v - m) ** 2, 0) / (arr.length - 1);
    return Math.sqrt(variance);
  }

  function median(arr) {
    if (!arr.length) return 0;
    const s = arr.slice().sort((a, b) => a - b);
    const mid = Math.floor(s.length / 2);
    return s.length % 2 ? s[mid] : (s[mid - 1] + s[mid]) / 2;
  }

  function clamp(val, low, high) {
    if (!Number.isFinite(val)) return low;
    return Math.min(high, Math.max(low, val));
  }

  function round4(val) {
    return Number(val.toFixed(4));
  }

  function getCookie(name) {
    const match = document.cookie.match(new RegExp("(^|; )" + name + "=([^;]*)"));
    return match ? decodeURIComponent(match[2]) : "";
  }

  function randomNonce() {
    if (window.crypto && window.crypto.getRandomValues) {
      const bytes = new Uint8Array(16);
      window.crypto.getRandomValues(bytes);
      return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
    }
    return String(Date.now()) + "-" + Math.random().toString(16).slice(2);
  }

  async function hmacSha256Hex(secret, message) {
    const enc = new TextEncoder();
    const key = await window.crypto.subtle.importKey(
      "raw",
      enc.encode(secret),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"]
    );
    const sig = await window.crypto.subtle.sign("HMAC", key, enc.encode(message));
    return Array.from(new Uint8Array(sig), (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function canonicalFeaturesJson(features) {
    const sortedKeys = FEATURE_NAMES.slice().sort();
    const ordered = {};
    for (const k of sortedKeys) ordered[k] = features[k];
    return JSON.stringify(ordered);
  }

  class BehaviourTracker {
    constructor(windowMs) {
      this.windowMs = windowMs || 15000;
      this.reset();
      this._bind();
    }

    reset() {
      this.windowStart = performance.now();
      this.activeKeys = new Map(); // event.code -> keydown performance.now()
      this.dwellTimes = [];
      this.flightTimes = []; // UD: previous keyup -> current keydown
      this.ddIntervals = []; // DD: previous keydown -> current keydown
      this.lastKeyDown = null;
      this.lastKeyUp = null;
      this.keyCount = 0;
      this.errorCount = 0;

      this.clickDownAt = null;
      this.lastClickAt = null;
      this.clickDwells = [];
      this.clickIntervals = [];
      this.doubleClicks = 0;

      this.mouseLast = null; // {x, y, t}
      this.mouseFirst = null;
      this.mouseVelocities = [];
      this.mousePathLen = 0;
      this.mouseEvents = 0;
    }

    _bind() {
      document.addEventListener("keydown", (e) => {
        if (e.repeat) return; // Ignore OS auto-repeat events
        const now = performance.now();
        const code = e.code || "unknown";

        if (!this.activeKeys.has(code)) {
          this.activeKeys.set(code, now);
        }

        if (this.lastKeyDown !== null) {
          const dd = now - this.lastKeyDown;
          if (dd >= 10 && dd <= 5000) this.ddIntervals.push(dd);
        }
        if (this.lastKeyUp !== null) {
          const ud = now - this.lastKeyUp;
          // Allow small negative overlap during fast rollover, clamp to >= 0 for stability.
          if (ud >= -150 && ud <= 4500) this.flightTimes.push(Math.max(0, ud));
        }

        this.lastKeyDown = now;
        this.keyCount += 1;

        if (e.code === "Backspace" || e.code === "Delete") {
          this.errorCount += 1;
        }
      });

      document.addEventListener("keyup", (e) => {
        const now = performance.now();
        const code = e.code || "unknown";
        if (this.activeKeys.has(code)) {
          const pressedAt = this.activeKeys.get(code);
          this.activeKeys.delete(code);
          const dwell = now - pressedAt;
          if (dwell >= 5 && dwell <= 1800) {
            this.dwellTimes.push(dwell);
          }
        }
        this.lastKeyUp = now;
      });

      document.addEventListener("mousedown", () => {
        const now = performance.now();
        this.clickDownAt = now;
        if (this.lastClickAt !== null) {
          const interval = now - this.lastClickAt;
          if (interval >= 40 && interval <= 25000) {
            this.clickIntervals.push(interval);
          }
        }
        this.lastClickAt = now;
      });

      document.addEventListener("mouseup", () => {
        if (this.clickDownAt !== null) {
          const dwell = performance.now() - this.clickDownAt;
          this.clickDownAt = null;
          if (dwell >= 10 && dwell <= 2500) {
            this.clickDwells.push(dwell);
          }
        }
      });

      document.addEventListener("dblclick", () => {
        this.doubleClicks += 1;
      });

      document.addEventListener("mousemove", (e) => {
        const now = performance.now();
        if (this.mouseLast && now - this.mouseLast.t < 20) return; // Throttle ~50 Hz
        const pt = { x: e.clientX, y: e.clientY, t: now };
        if (!this.mouseFirst) this.mouseFirst = pt;

        if (this.mouseLast) {
          const dtSec = (now - this.mouseLast.t) / 1000;
          const dist = Math.hypot(pt.x - this.mouseLast.x, pt.y - this.mouseLast.y);
          if (dtSec > 0 && dist > 0.5) {
            const vel = dist / dtSec;
            if (vel <= 9500) this.mouseVelocities.push(vel);
            this.mousePathLen += dist;
            this.mouseEvents += 1;
          }
        }
        this.mouseLast = pt;
      }, { passive: true });
    }

    extract() {
      const elapsedMs = Math.max(1000, performance.now() - this.windowStart);
      const elapsedMin = elapsedMs / 60000;
      const ddMean = mean(this.ddIntervals);
      const ddStd = stdDev(this.ddIntervals);
      const rhythmCv = ddMean > 1 ? ddStd / ddMean : 0;

      let straightness = 0;
      if (this.mouseFirst && this.mouseLast && this.mousePathLen > 10) {
        const net = Math.hypot(this.mouseLast.x - this.mouseFirst.x, this.mouseLast.y - this.mouseFirst.y);
        straightness = clamp(net / this.mousePathLen, 0, 1);
      }

      const features = {
        cpm: round4(clamp(this.keyCount / elapsedMin, 0, 1500)),
        error_rate: round4(clamp(this.keyCount ? this.errorCount / this.keyCount : 0, 0, 1)),
        dwell_avg: round4(clamp(mean(this.dwellTimes), 0, 2000)),
        dwell_std: round4(clamp(stdDev(this.dwellTimes), 0, 1500)),
        dwell_median: round4(clamp(median(this.dwellTimes), 0, 2000)),
        flight_avg: round4(clamp(mean(this.flightTimes), 0, 5000)),
        flight_std: round4(clamp(stdDev(this.flightTimes), 0, 5000)),
        flight_median: round4(clamp(median(this.flightTimes), 0, 5000)),
        dd_avg: round4(clamp(ddMean, 0, 6000)),
        rhythm_cv: round4(clamp(rhythmCv, 0, 5)),
        click_dwell_avg: round4(clamp(mean(this.clickDwells), 0, 3000)),
        click_interval_avg: round4(clamp(mean(this.clickIntervals), 0, 30000)),
        double_click_count: round4(clamp(this.doubleClicks, 0, 200)),
        mouse_velocity_avg: round4(clamp(mean(this.mouseVelocities), 0, 10000)),
        mouse_velocity_std: round4(clamp(stdDev(this.mouseVelocities), 0, 10000)),
        mouse_straightness: round4(clamp(straightness, 0, 1)),
      };

      return {
        features,
        window_ms: Math.round(clamp(elapsedMs, 1000, 120000)),
        key_events: Math.min(5000, this.keyCount),
        mouse_events: Math.min(20000, this.mouseEvents),
      };
    }

    async buildSignedPayload(signingSecret) {
      const snap = this.extract();
      const timestamp = Date.now();
      const nonce = randomNonce();
      const signingStr = `${timestamp}:${nonce}:${canonicalFeaturesJson(snap.features)}`;
      const signature = signingSecret ? await hmacSha256Hex(signingSecret, signingStr) : "";
      return { ...snap, timestamp, nonce, signature };
    }
  }

  function renderTelemetry(features) {
    const map = {
      "m-cpm": features.cpm.toFixed(1),
      "m-dwell": features.dwell_avg.toFixed(1) + " ms",
      "m-flight": features.flight_avg.toFixed(1) + " ms",
      "m-rhythm": features.rhythm_cv.toFixed(2),
      "m-vel": features.mouse_velocity_avg.toFixed(0) + " px/s",
      "m-straight": features.mouse_straightness.toFixed(2),
      "m-click": features.click_dwell_avg.toFixed(0) + " ms",
      "m-err": (features.error_rate * 100).toFixed(1) + "%",
    };
    for (const [id, text] of Object.entries(map)) {
      const el = document.getElementById(id);
      if (el) el.textContent = text;
    }
  }

  function setStatus(id, text, cls) {
    const el = document.getElementById(id);
    if (!el) return;
    el.textContent = text;
    el.className = "alert " + (cls || "");
  }

  document.addEventListener("DOMContentLoaded", () => {
    const root = document.getElementById("bio-app");
    if (!root) return;

    const mode = root.dataset.mode || "login";
    const windowMs = parseInt(root.dataset.windowMs || "15000", 10);
    const signingSecret = root.dataset.signingSecret || "";
    const tracker = new BehaviourTracker(windowMs);

    // Live telemetry refresh every 750ms
    setInterval(() => {
      const snap = tracker.extract();
      renderTelemetry(snap.features);
      const bar = document.getElementById("window-progress");
      if (bar) {
        const pct = Math.min(100, Math.round((snap.window_ms / windowMs) * 100));
        bar.style.width = pct + "%";
      }
    }, 750);

    // Login page: attach unsigned snapshot (server scores only after password auth)
    if (mode === "login") {
      const form = document.getElementById("login-form");
      const hidden = document.getElementById("behaviour_json");
      if (form && hidden) {
        form.addEventListener("submit", () => {
          const snap = tracker.extract();
          if (snap.key_events >= 4) {
            hidden.value = JSON.stringify(snap);
          }
        });
      }
      return;
    }

    // Enrollment page
    if (mode === "enroll") {
      const submitBtn = document.getElementById("btn-capture-enroll");
      const textArea = document.getElementById("typing-pad");
      const countEl = document.getElementById("enroll-count");
      const minRequired = parseInt(root.dataset.minSamples || "5", 10);
      const enrollBar = document.getElementById("enroll-progress");
      const continueBtn = document.getElementById("btn-go-workspace");

      if (submitBtn) {
        submitBtn.addEventListener("click", async () => {
          const snap = tracker.extract();
          if (snap.key_events < 12) {
            setStatus("bio-status", "Keep typing naturally (at least 12 keystrokes) before submitting a window.", "alert-warning");
            return;
          }
          submitBtn.disabled = true;
          try {
            const payload = await tracker.buildSignedPayload(signingSecret);
            const resp = await fetch("/api/enroll/", {
              method: "POST",
              headers: {
                "Content-Type": "application/json",
                "X-CSRFToken": getCookie("csrftoken"),
              },
              body: JSON.stringify(payload),
            });
            const data = await resp.json();
            if (!resp.ok) {
              setStatus("bio-status", data.message || "Enrollment request rejected.", "alert-error");
            } else {
              if (countEl) countEl.textContent = `${data.enrollment_count} / ${data.min_required}`;
              if (enrollBar) {
                const pct = Math.min(100, Math.round((data.enrollment_count / data.min_required) * 100));
                enrollBar.style.width = pct + "%";
                if (data.is_enrolled) enrollBar.classList.add("ok");
              }
              if (data.is_enrolled && continueBtn) continueBtn.style.display = "inline-flex";
              setStatus(
                "bio-status",
                data.is_enrolled
                  ? `Saved encrypted sample #${data.enrollment_count}. Dual ML profile active (v${data.model_version}).`
                  : `Saved encrypted sample #${data.enrollment_count}. Collect ${Math.max(0, minRequired - data.enrollment_count)} more.`,
                "alert-success"
              );
              tracker.reset();
              if (textArea) textArea.value = "";
            }
          } catch (err) {
            setStatus("bio-status", "Network error while saving encrypted sample.", "alert-error");
          } finally {
            submitBtn.disabled = false;
          }
        });
      }
      return;
    }

    // Workspace continuous authentication
    if (mode === "workspace") {
      const verifyBtn = document.getElementById("btn-verify-now");
      const impBtn = document.getElementById("btn-test-impersonation");
      const autoToggle = document.getElementById("auto-verify-toggle");
      const riskVal = document.getElementById("risk-value");
      const riskBar = document.getElementById("risk-bar");
      const ifVal = document.getElementById("if-score");
      const svmVal = document.getElementById("svm-score");
      const decVal = document.getElementById("decision-badge");

      function updateRiskUI(data) {
        if (riskVal) riskVal.textContent = `${Number(data.risk_score).toFixed(1)} / 100`;
        if (riskBar) {
          riskBar.style.width = `${Math.min(100, data.risk_score)}%`;
          riskBar.className = "progress-fill " + (data.risk_score >= 75 ? "danger" : data.risk_score >= 45 ? "warn" : "ok");
        }
        if (ifVal && data.iforest_anomaly != null) ifVal.textContent = Number(data.iforest_anomaly).toFixed(3);
        if (svmVal && data.ocsvm_anomaly != null) svmVal.textContent = Number(data.ocsvm_anomaly).toFixed(3);
        if (decVal) {
          decVal.textContent = data.decision;
          decVal.className = "badge " + (data.decision === "allow" ? "badge-ok" : data.decision === "mfa_challenge" ? "badge-warn" : "badge-danger");
        }
      }

      async function runVerify(force) {
        const snap = tracker.extract();
        if (!force && snap.key_events < 6 && snap.mouse_events < 10) return;
        if (force && snap.key_events < 4 && snap.mouse_events < 5) {
          setStatus("bio-status", "Type a few characters or move the mouse first.", "alert-warning");
          return;
        }
        try {
          const payload = await tracker.buildSignedPayload(signingSecret);
          const resp = await fetch("/api/verify/", {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "X-CSRFToken": getCookie("csrftoken"),
            },
            body: JSON.stringify(payload),
          });
          const data = await resp.json();
          if (data.status === "terminated" && data.redirect) {
            window.location.href = data.redirect;
            return;
          }
          if (data.status === "mfa_required" && data.redirect) {
            window.location.href = data.redirect;
            return;
          }
          if (!resp.ok) {
            setStatus("bio-status", data.message || "Verification failed.", "alert-error");
            return;
          }
          updateRiskUI(data);
          setStatus(
            "bio-status",
            `Verified window — risk ${data.risk_score}/100 (IF=${data.iforest_anomaly}, SVM=${data.ocsvm_anomaly})`,
            "alert-success"
          );
          tracker.reset();
        } catch (err) {
          setStatus("bio-status", "Continuous verification request failed.", "alert-error");
        }
      }

      if (verifyBtn) verifyBtn.addEventListener("click", () => runVerify(true));
      setInterval(() => {
        if (autoToggle && autoToggle.checked) runVerify(false);
      }, windowMs);

      if (impBtn) {
        impBtn.addEventListener("click", async () => {
          impBtn.disabled = true;
          try {
            const resp = await fetch("/api/impersonation-test/", {
              method: "POST",
              headers: { "X-CSRFToken": getCookie("csrftoken") },
            });
            const data = await resp.json();
            if (!resp.ok) {
              setStatus("bio-status", data.message || "Impersonation test failed.", "alert-error");
            } else {
              updateRiskUI(data);
              const devText = (data.top_deviations || [])
                .map((d) => `${d.feature} (${d.z_score}σ)`)
                .join(", ");
              setStatus(
                "bio-status",
                `Impostor simulation scored risk ${data.risk_score}/100 → decision: ${data.decision}` +
                  (devText ? ` | top drift: ${devText}` : ""),
                data.decision === "allow" ? "alert-warning" : "alert-error"
              );
            }
          } catch (err) {
            setStatus("bio-status", "Impersonation test error.", "alert-error");
          } finally {
            impBtn.disabled = false;
          }
        });
      }
    }
  });
})();
