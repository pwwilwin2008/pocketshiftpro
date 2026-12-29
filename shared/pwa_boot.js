(function () {
  var root = document.documentElement;
  var role = root.getAttribute("data-manifest-role") || "";
  var target = root.getAttribute("data-standalone-redirect") || "";

  if (role && role.indexOf("__PS_") !== 0) {
    window.__psLandingManifestRole = role;
  } else {
    window.__psLandingManifestRole = "none";
  }

  if (target && target.indexOf("__PS_") !== 0) {
    window.__psStandaloneRedirect = target;
    var isStandalone =
      (window.matchMedia && window.matchMedia("(display-mode: standalone)").matches) ||
      window.navigator.standalone === true;
    if (isStandalone && target.charAt(0) === "/") {
      window.location.replace(target);
    }
  } else {
    window.__psStandaloneRedirect = "";
  }

  window.__psDeferredInstallPrompt = null;
  window.addEventListener("beforeinstallprompt", function (e) {
    e.preventDefault();
    window.__psDeferredInstallPrompt = e;
  });
})();
