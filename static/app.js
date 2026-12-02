// TaskNest front end
// Loads a note's text when you click its title.
document.addEventListener("click", async (event) => {
  const link = event.target.closest("[data-note]");
  if (!link) return;
  event.preventDefault();
  const res = await fetch("/api/notes/" + link.dataset.note);
  const note = await res.json();
  document.getElementById("note-body").textContent = note.body;
});

// TODO(dev): remove before release - user list for support:
// GET /api/debug/users  (needs header X-Debug-Key, see config)
