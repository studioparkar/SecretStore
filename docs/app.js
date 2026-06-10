document.addEventListener('DOMContentLoaded', () => {
  const menuButton = document.querySelector('[data-menu-button]');
  const sidebarLinks = document.querySelectorAll('.sidebar a');
  const copyButtons = document.querySelectorAll('[data-copy]');

  if (menuButton) {
    menuButton.addEventListener('click', () => {
      document.body.classList.toggle('nav-open');
    });
  }

  sidebarLinks.forEach(link => {
    link.addEventListener('click', () => {
      document.body.classList.remove('nav-open');
    });
  });

  copyButtons.forEach(button => {
    button.addEventListener('click', async () => {
      const selector = button.getAttribute('data-copy');
      const source = selector ? document.querySelector(selector) : null;
      if (!source) return;
      try {
        await navigator.clipboard.writeText(source.textContent ?? '');
        const original = button.textContent;
        button.textContent = 'Copied';
        setTimeout(() => {
          button.textContent = original;
        }, 1400);
      } catch {
        button.textContent = 'Copy failed';
      }
    });
  });
});
