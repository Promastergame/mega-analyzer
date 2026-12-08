(() => {
  const section = document.getElementById('media-forensics');
  if (!section) return;

  section.addEventListener('click', event => {
    const button = event.target.closest('[data-thumbnail-toggle]');
    if (button) {
      const hidden = button.closest('.media-thumb').classList.toggle('is-sensitive-hidden');
      button.textContent = hidden ? button.dataset.show : button.dataset.hide;
      button.setAttribute('aria-expanded', String(!hidden));
    }
  });
})();
