(function () {
  "use strict";

  function detectLang() {
    var lang = (document.documentElement.getAttribute("lang") || "").toLowerCase();
    if (lang.indexOf("uk") === 0) return "uk";
    if (window.location.pathname.indexOf("/uk/") !== -1) return "uk";
    return "en";
  }

  function currentPage() {
    var path = window.location.pathname || "";
    var marker = "/" + detectLang() + "/";
    var idx = path.lastIndexOf(marker);
    if (idx !== -1) {
      var rel = path.slice(idx + marker.length);
      if (!rel || rel.endsWith("/")) return rel + "index.html";
      return rel;
    }
    var parts = path.split("/");
    var last = parts[parts.length - 1];
    return last || "index.html";
  }

  function prefixToManualRoot() {
    var root = typeof path_to_root === "string" ? path_to_root : "";
    return root + "../";
  }

  function mount() {
    var lang = detectLang();
    var page = currentPage();
    var base = prefixToManualRoot();
    var enHref = base + "en/" + page;
    var ukHref = base + "uk/" + page;
    var indexHref = base + "index.html";

    var switcher = document.createElement("span");
    switcher.className = "sokoly-lang-switch";
    switcher.setAttribute("role", "navigation");
    switcher.setAttribute("aria-label", lang === "uk" ? "Вибір мови" : "Language selector");

    var enLink = document.createElement("a");
    enLink.href = enHref;
    enLink.hreflang = "en";
    enLink.textContent = "EN";
    if (lang === "en") enLink.className = "active";

    var sep = document.createElement("span");
    sep.className = "sep";
    sep.textContent = "/";

    var ukLink = document.createElement("a");
    ukLink.href = ukHref;
    ukLink.hreflang = "uk";
    ukLink.textContent = "УКР";
    if (lang === "uk") ukLink.className = "active";

    switcher.appendChild(enLink);
    switcher.appendChild(sep);
    switcher.appendChild(ukLink);

    var rightButtons = document.querySelector(".right-buttons");
    if (rightButtons) {
      rightButtons.appendChild(switcher);
    }

    var content = document.querySelector("main") || document.querySelector(".content");
    if (content) {
      var footer = document.createElement("footer");
      footer.className = "sokoly-lang-footer";

      var alt = document.createElement("a");
      if (lang === "en") {
        alt.href = ukHref;
        alt.hreflang = "uk";
        alt.textContent = "Читати цю сторінку українською →";
      } else {
        alt.href = enHref;
        alt.hreflang = "en";
        alt.textContent = "Read this page in English →";
      }

      var home = document.createElement("a");
      home.href = indexHref;
      home.textContent = lang === "uk" ? "← Вибір мови" : "← Language selector";

      footer.appendChild(home);
      footer.appendChild(alt);
      content.appendChild(footer);
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", mount);
  } else {
    mount();
  }
})();
