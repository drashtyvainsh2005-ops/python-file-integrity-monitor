// Small shared helpers for the File Integrity Monitor UI.
// Page-specific interactivity (baseline/scan buttons, alert actions,
// scan detail modal) lives inline in each template's {% block scripts %}.

document.addEventListener('DOMContentLoaded', () => {
  // Auto-dismiss flash messages after a few seconds.
  document.querySelectorAll('.flash').forEach((el) => {
    setTimeout(() => { el.style.transition = 'opacity 0.4s'; el.style.opacity = '0'; }, 4000);
  });
});
