/**
 * CSP-safe event binder.
 * Replaces inline on* handlers with data-csp-* attributes.
 *
 * Examples:
 *   data-csp-click=minimize_chatbot
 *   data-csp-click=clicked_on_emoji data-csp-args=BASE64_JSON
 *   data-csp-mouseover=custom_button_change data-csp-args=...
 *   data-csp-mouseout=custom_button_change_normal
 *   data-csp-change=check_for_csat_transcript
 *   data-csp-paste=user_input_paste
 *   data-csp-blur=sanitize_special_characters data-csp-args=...
 *   data-csp-url=https://example.com   (with data-csp-click=csp_open_url)
 */
(function () {
  function decodeArgsRaw(argsRaw) {
    try {
      return JSON.parse(argsRaw);
    } catch (e) {}
    try {
      if (typeof atob === "function") {
        return JSON.parse(atob(argsRaw));
      }
    } catch (e) {}
    return null;
  }

  function resolveArgs(el, event, argsRaw) {
    if (argsRaw === null || argsRaw === undefined || argsRaw === "") {
      return null;
    }
    var parsed = decodeArgsRaw(argsRaw);
    if (!Array.isArray(parsed)) {
      return null;
    }
    return parsed.map(function (value) {
      if (value === "$this") {
        return el;
      }
      if (value === "$event") {
        return event;
      }
      return value;
    });
  }

  window.csp_open_url = function () {
    var url = this.getAttribute("data-csp-url");
    if (!url) {
      var decoded = decodeArgsRaw(this.getAttribute("data-csp-args") || "");
      if (decoded && decoded.length) {
        url = decoded[0];
      }
    }
    if (url) {
      window.open(url);
    }
  };

  // Same-tab navigation (migrated from inline onclick="window.location='...'")
  window.csp_navigate = function () {
    var url = this.getAttribute("data-csp-url");
    if (!url) {
      var decoded = decodeArgsRaw(this.getAttribute("data-csp-args") || "");
      if (decoded && decoded.length) {
        url = decoded[0];
      }
    }
    if (url) {
      window.location = url;
    }
  };

  window.csp_navigate_hash = function () {
    var hash = this.getAttribute("data-csp-url");
    if (!hash) {
      var decoded = decodeArgsRaw(this.getAttribute("data-csp-args") || "");
      if (decoded && decoded.length) {
        hash = decoded[0];
      }
    }
    if (hash) {
      window.location.hash = hash;
    }
  };

  window._csp_img_fallback = function () {
    var decoded = decodeArgsRaw(this.getAttribute("data-csp-args") || "");
    var src = decoded && decoded.length ? decoded[0] : null;
    if (!src) {
      src = this.getAttribute("data-csp-url");
    }
    this.onerror = null;
    if (src) {
      this.src = src;
    }
  };

  window._csp_clear_invalid_value = function () {
    if (this.validity && !this.validity.valid) {
      this.value = "";
    }
  };

  // Alphanumeric + space keypress filter (migrated from inline onkeypress charCode checks)
  window._csp_return_isAlphaNumKey = function (event) {
    if (!event) {
      return true;
    }
    var c = event.charCode;
    var ok =
      (c >= 65 && c <= 90) ||
      (c >= 97 && c <= 122) ||
      (c >= 48 && c <= 57) ||
      c === 32;
    if (!ok && event.preventDefault) {
      event.preventDefault();
    }
    return ok;
  };

  // edit_intent_revised lock/unlock icons
  window._csp_editor_mode_change = function () {
    var decoded = decodeArgsRaw(this.getAttribute("data-csp-args") || "");
    if (!decoded || decoded.length < 2) {
      return;
    }
    if (window.editor) {
      window.editor.editor_mode = decoded[0];
    }
    if (typeof window.changeMode === "function") {
      window.changeMode(decoded[1]);
    }
  };

  // analytics/individual_export.html uses Django var as handler name
  window.csp_call_export_function = function () {
    var name = this.getAttribute("data-csp-export") || "";
    if (name && typeof window[name] === "function") {
      window[name].call(this);
    }
  };

  // theme footer send button: only send on wider viewports
  window._csp_send_message_if_wide = function () {
    if (window.outerWidth > 450 && typeof window.send_message === "function") {
      window.send_message();
    }
  };

  // Close action menu then restart (former inline $("#bot_action_opner_btn").click(); restart_chatbot(this))
  window._csp_close_action_menu_and_restart = function () {
    try {
      if (window.jQuery) {
        window.jQuery("#bot_action_opner_btn").click();
      } else {
        var btn = document.getElementById("bot_action_opner_btn");
        if (btn) {
          btn.click();
        }
      }
    } catch (e) {}
    if (typeof window.restart_chatbot === "function") {
      return window.restart_chatbot.call(this);
    }
  };

  // Click an element by id (former document.getElementById('...').click())
  window._csp_click_by_id = function (id) {
    if (!id) {
      var decoded = decodeArgsRaw(this.getAttribute("data-csp-args") || "");
      id = decoded && decoded.length ? decoded[0] : null;
    }
    if (!id) {
      return;
    }
    var el = document.getElementById(id);
    if (el) {
      el.click();
    }
  };

  // sticky menu item: send then close menu (migrated from inline onclick chain)
  window._csp_send_sticky_no_input_and_close = function () {
    var decoded = decodeArgsRaw(this.getAttribute("data-csp-args") || "");
    if (
      decoded &&
      typeof window.send_sticky_message_no_input === "function"
    ) {
      window.send_sticky_message_no_input.apply(this, decoded);
    }
    try {
      if (window.jQuery) {
        window.jQuery(".bot-sticky-menu-close-btn-wrapper").click();
      }
    } catch (e) {}
  };

  window._csp_native_close = function () {
    try {
      if (window.android && typeof window.android.close === "function") {
        window.android.close();
      }
    } catch (e) {}
    try {
      if (
        window.webkit &&
        webkit.messageHandlers &&
        webkit.messageHandlers.close
      ) {
        webkit.messageHandlers.close.postMessage("close");
      }
    } catch (e) {}
  };

  // Used where old markup had onwheel="event.preventDefault();"
  window._csp_prevent_default = function (event) {
    if (event && event.preventDefault) {
      event.preventDefault();
    }
  };

  // Used where old markup had onkeypress="return isNumberKey(event)"
  window._csp_return_isNumberKey = function (event) {
    if (typeof window.isNumberKey === "function") {
      return window.isNumberKey(event);
    }
    return true;
  };
  window._csp_return_isNumberKeyRD = function (event) {
    if (typeof window.isNumberKeyRD === "function") {
      return window.isNumberKeyRD(event);
    }
    return true;
  };

  // Former inline "return event.charCode >= 48" keypress/paste digit filters
  window.csp_keypress_digits_only = function (event) {
    if (!event) {
      return true;
    }
    return event.charCode >= 48;
  };
  window.csp_keypress_alnum_space = function (event) {
    return window._csp_return_isAlphaNumKey(event);
  };

  // Block e/E/+/-/. in number fields (migrated from inline onkeydown if-chain)
  window._csp_block_invalid_number_keys = function (event) {
    if (!event) {
      return;
    }
    var k = event.key;
    if (k === "e" || k === "E" || k === "+" || k === "-" || k === ".") {
      event.preventDefault();
    }
  };

  function invokeAction(action, el, event) {
    if (!action) {
      return true;
    }
    var args = resolveArgs(el, event, el.getAttribute("data-csp-args"));
    var ok = true;
    action.split(";").forEach(function (part, idx) {
      var name = String(part || "").trim();
      if (!name) {
        return;
      }
      if (name.indexOf(".") !== -1) {
        var bits = name.split(".");
        var ctx = window;
        for (var i = 0; i < bits.length - 1; i++) {
          ctx = ctx && ctx[bits[i]];
        }
        var method = bits[bits.length - 1];
        if (ctx && typeof ctx[method] === "function") {
          var dottedResult;
          if (idx === 0 && args !== null) {
            dottedResult = ctx[method].apply(ctx, args);
          } else {
            dottedResult = ctx[method].call(ctx, event);
          }
          if (dottedResult === false) {
            ok = false;
          }
        }
        return;
      }
      if (typeof window[name] !== "function") {
        return;
      }
      var result;
      if (idx === 0 && args !== null) {
        result = window[name].apply(el, args);
      } else {
        // Prefer passing event for key/input handlers with no explicit args.
        result = window[name].call(el, event);
      }
      if (result === false) {
        ok = false;
      }
    });
    return ok;
  }

  function bindDelegated(domEvent, attrName, useCapture) {
    document.addEventListener(
      domEvent,
      function (event) {
        var el = event.target.closest("[" + attrName + "]");
        if (!el) {
          return;
        }
        if (
          domEvent === "click" &&
          (el.tagName === "A" || el.getAttribute("href") === "#")
        ) {
          event.preventDefault();
        }
        var ok = invokeAction(el.getAttribute(attrName), el, event);
        if (ok === false && event && event.preventDefault) {
          event.preventDefault();
        }
      },
      // blur/focus/error/load do not bubble — must use capture
      !!useCapture
    );
  }

  bindDelegated("click", "data-csp-click");
  bindDelegated("mouseover", "data-csp-mouseover");
  bindDelegated("mouseout", "data-csp-mouseout");
  bindDelegated("change", "data-csp-change");
  bindDelegated("input", "data-csp-input");
  bindDelegated("keydown", "data-csp-keydown");
  bindDelegated("keyup", "data-csp-keyup");
  bindDelegated("keypress", "data-csp-keypress");
  bindDelegated("paste", "data-csp-paste");
  bindDelegated("focusout", "data-csp-focusout");
  bindDelegated("blur", "data-csp-blur", true);
  bindDelegated("focus", "data-csp-focus", true);
  bindDelegated("dblclick", "data-csp-dblclick");
  bindDelegated("submit", "data-csp-submit");
  // scroll does not bubble — use capture so delegated handlers fire
  bindDelegated("scroll", "data-csp-scroll", true);
  bindDelegated("wheel", "data-csp-wheel");
  bindDelegated("touchstart", "data-csp-touchstart");
  bindDelegated("touchend", "data-csp-touchend");
  bindDelegated("error", "data-csp-error", true);
  bindDelegated("load", "data-csp-load", true);

  document.addEventListener(
    "keydown",
    function (event) {
      if (event.key !== "Enter" && event.key !== " ") {
        return;
      }
      var el = event.target.closest("[data-csp-click][role='button']");
      if (!el) {
        return;
      }
      event.preventDefault();
      invokeAction(el.getAttribute("data-csp-click"), el, event);
    },
    false
  );
})();
