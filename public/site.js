
'use strict';

(() => {
  const init = () => {
    const menuButton = document.getElementById('menu-button');
    const navigation = document.getElementById('main-navigation');

    // Menu de navigation mobile
    if (menuButton && navigation) {
      const closeMenu = () => {
        navigation.classList.remove('open');
        menuButton.setAttribute('aria-expanded', 'false');
      };

      menuButton.addEventListener('click', () => {
        const isOpen = navigation.classList.toggle('open');
        menuButton.setAttribute('aria-expanded', String(isOpen));
      });

      navigation.querySelectorAll('a').forEach((link) => {
        link.addEventListener('click', closeMenu);
      });

      document.addEventListener('keydown', (event) => {
        if (event.key === 'Escape') {
          closeMenu();
        }
      });
    }

    // Année automatique si l'élément existe
    const yearElement = document.getElementById('current-year');

    if (yearElement) {
      yearElement.textContent = String(new Date().getFullYear());
    }
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init, { once: true });
  } else {
    init();
  }
})();
