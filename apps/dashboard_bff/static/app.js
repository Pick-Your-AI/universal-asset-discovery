/* UAD Dashboard BFF Progressive Enhancement (Zero private URL/storage state) */
(function () {
  "use strict";

  function announce(regionId, text) {
    var el = document.getElementById(regionId);
    if (el && typeof text === "string") {
      el.textContent = text;
    }
  }

  document.addEventListener("DOMContentLoaded", function () {
    var form = document.getElementById("tenant-switch-form");
    if (form) {
      form.addEventListener("submit", function () {
        announce("status-region", "Switching active tenant workspace.");
      });
    }

    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape") {
        var openDetails = document.querySelectorAll("details[open]");
        openDetails.forEach(function (node) {
          node.removeAttribute("open");
        });
      }
    });
  });
})();
