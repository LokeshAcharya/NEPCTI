/* Keyboard handling only. Every page works with this file blocked: the forms
   post on their own and the server does the deciding. Loaded from the same
   origin so the content security policy needs no inline-script exception. */
(function () {
  "use strict";

  var rows = Array.prototype.slice.call(
    document.querySelectorAll("[data-queue-row]")
  );
  var at = -1;

  function focusRow(index) {
    if (!rows.length) return;
    at = Math.max(0, Math.min(rows.length - 1, index));
    rows[at].focus();
    rows[at].scrollIntoView({ block: "nearest" });
  }

  function typing(target) {
    if (!target) return false;
    var name = (target.tagName || "").toLowerCase();
    return name === "input" || name === "textarea" || name === "select" ||
           target.isContentEditable;
  }

  document.addEventListener("keydown", function (event) {
    if (event.ctrlKey || event.metaKey || event.altKey) return;
    if (typing(event.target)) return;

    if (event.key === "j") {
      event.preventDefault();
      focusRow(at + 1);
    } else if (event.key === "k") {
      event.preventDefault();
      focusRow(at - 1);
    } else if (event.key === "/") {
      var search = document.getElementById("q");
      if (search) {
        event.preventDefault();
        search.focus();
        search.select();
      }
    } else if (event.key === "?") {
      var help = document.getElementById("shortcuts");
      if (help) help.hidden = !help.hidden;
    }
  });
})();
