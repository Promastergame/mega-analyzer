(() => {
  const section = document.getElementById('media-forensics');
  if (!section) return;

  section.addEventListener('click', event => {
    const button = event.target.closest('[data-thumbnail-toggle]');
    if (!button) return;
    const thumb = button.closest('.media-thumb');
    const img = thumb.querySelector('img[data-src]');
    if (!img) return;
    const revealed = img.hasAttribute('hidden');
    if (revealed) {
      img.src = img.dataset.src;
      img.removeAttribute('hidden');
      const placeholder = thumb.querySelector('.media-img-placeholder');
      if (placeholder) placeholder.remove();
    } else {
      img.removeAttribute('src');
      img.setAttribute('hidden', '');
      const placeholder = document.createElement('span');
      placeholder.className = 'media-img-placeholder';
      placeholder.setAttribute('role', 'img');
      placeholder.textContent = button.dataset.hiddenLabel || 'Thumbnail hidden';
      thumb.insertBefore(placeholder, img);
    }
    thumb.classList.toggle('is-sensitive-hidden', !revealed);
    button.textContent = revealed ? button.dataset.hide : button.dataset.show;
    button.setAttribute('aria-expanded', String(revealed));
  });
})();
